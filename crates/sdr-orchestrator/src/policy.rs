use std::collections::VecDeque;

use aws_lc_rs::digest::{SHA384, digest};

/// First-class lifecycle / privacy mode driving the orchestrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleMode {
    Active,
    IdleBackground,
    SuspendedSensitive,
}

/// Host behavior when a password / PIN / UAC sensitive field becomes active (Seam 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensitiveFieldBehavior {
    /// IME-style behavior: immediately sever all connections and stop all probes.
    CloseAllConnections,
    /// Remote-control behavior: keep QUIC video/HID transport alive while suppressing
    /// clipboard sync and recording tombstones for any sensitive-period clipboard writes.
    KeepTransportAliveSuppressSideChannels,
}

/// Host-injected lifecycle policy trait (Seam 3).
pub trait HostLifecyclePolicy: Send + Sync + std::fmt::Debug {
    fn sensitive_field_behavior(&self) -> SensitiveFieldBehavior;
    fn close_on_idle_background(&self) -> bool;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RemoteControlLifecyclePolicy;

impl HostLifecyclePolicy for RemoteControlLifecyclePolicy {
    fn sensitive_field_behavior(&self) -> SensitiveFieldBehavior {
        SensitiveFieldBehavior::KeepTransportAliveSuppressSideChannels
    }

    fn close_on_idle_background(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StrictDisconnectLifecyclePolicy;

impl HostLifecyclePolicy for StrictDisconnectLifecyclePolicy {
    fn sensitive_field_behavior(&self) -> SensitiveFieldBehavior {
        SensitiveFieldBehavior::CloseAllConnections
    }

    fn close_on_idle_background(&self) -> bool {
        true
    }
}

const MAX_TOMBSTONES: usize = 64;

/// Tracks SHA-384 tombstones for clipboard content created while `sensitive_field_active` is true,
/// guaranteeing sensitive-period clipboard writes are never retroactively synced after exiting the
/// password/PIN field.
#[derive(Clone, Debug, Default)]
pub struct ClipboardTombstoneGuard {
    sensitive_active: bool,
    tombstones: VecDeque<[u8; 48]>,
}

impl ClipboardTombstoneGuard {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_sensitive_active(&self) -> bool {
        self.sensitive_active
    }

    pub fn set_sensitive_active(&mut self, active: bool) {
        self.sensitive_active = active;
    }

    /// Evaluates a local clipboard change.
    /// Returns `false` (suppress & tombstone) if sensitive mode is active or if the content matches
    /// a previously recorded sensitive-period tombstone.
    pub fn should_sync_clipboard_bytes(&mut self, content: &[u8]) -> bool {
        let hash = sha384_array(content);
        if self.sensitive_active {
            if !self.tombstones.contains(&hash) {
                if self.tombstones.len() >= MAX_TOMBSTONES {
                    self.tombstones.pop_front();
                }
                self.tombstones.push_back(hash);
            }
            return false;
        }
        !self.tombstones.contains(&hash)
    }

    #[must_use]
    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }
}

fn sha384_array(data: &[u8]) -> [u8; 48] {
    let d = digest(&SHA384, data);
    d.as_ref().try_into().expect("SHA-384 is 48 bytes")
}
