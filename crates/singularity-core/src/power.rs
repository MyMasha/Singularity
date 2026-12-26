//! Power Telemetry (`/sys/class/power_supply` on Linux), Energy Saver Activation Policies,
//! Shader Battery Adaptation, and Power Policy Orchestrator.

use crate::telemetry::{HealthStatus, SubsystemDiagnostics, SubsystemHealthSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Live host power-supply telemetry sampled without external dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerTelemetry {
    pub on_ac_power: bool,
    pub battery_percent: Option<u8>,
    pub is_charging: bool,
    pub os_battery_saver: bool,
}

impl Default for PowerTelemetry {
    fn default() -> Self {
        Self {
            on_ac_power: true,
            battery_percent: None,
            is_charging: false,
            os_battery_saver: false,
        }
    }
}

impl PowerTelemetry {
    /// Samples current host AC / battery / OS power-saver status.
    /// - On Linux: reads `/sys/class/power_supply/*` and `/sys/firmware/acpi/platform_profile`.
    /// - On Windows: queries Win32 `GetSystemPowerStatus` (AC line, battery %, charging, Windows Battery Saver).
    pub fn sample() -> Self {
        #[cfg(target_os = "linux")]
        {
            let mut telemetry = Self::from_sysfs_dir(Path::new("/sys/class/power_supply"));
            if let Ok(profile) = std::fs::read_to_string("/sys/firmware/acpi/platform_profile") {
                if profile.trim().eq_ignore_ascii_case("low-power") {
                    telemetry.os_battery_saver = true;
                }
            }
            telemetry
        }

        #[cfg(target_os = "windows")]
        {
            #[repr(C)]
            struct SystemPowerStatus {
                ac_line_status: u8,
                battery_flag: u8,
                battery_life_percent: u8,
                system_status_flag: u8,
                battery_life_time: u32,
                battery_full_life_time: u32,
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
            }
            let mut status = SystemPowerStatus {
                ac_line_status: 255,
                battery_flag: 255,
                battery_life_percent: 255,
                system_status_flag: 0,
                battery_life_time: u32::MAX,
                battery_full_life_time: u32::MAX,
            };
            // SAFETY: `&mut status` points to a valid, properly aligned, writable
            // `SystemPowerStatus` struct matching the Win32 `SYSTEM_POWER_STATUS` layout.
            let ok = unsafe { GetSystemPowerStatus(&mut status) };
            if ok != 0 {
                Self::from_windows_power_status(
                    status.ac_line_status,
                    status.battery_flag,
                    status.battery_life_percent,
                    status.system_status_flag,
                )
            } else {
                Self::default()
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Self::default()
        }
    }

    /// Parses raw Win32 `SYSTEM_POWER_STATUS` byte fields into [`PowerTelemetry`]
    /// (also used for deterministic cross-platform unit tests).
    pub fn from_windows_power_status(
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
    ) -> Self {
        const BATTERY_FLAG_CHARGING: u8 = 0x08;
        const BATTERY_FLAG_NO_BATTERY: u8 = 0x80;
        const UNKNOWN_BYTE: u8 = 0xFF;

        let no_battery = battery_flag != UNKNOWN_BYTE && (battery_flag & BATTERY_FLAG_NO_BATTERY) != 0;
        let is_charging = !no_battery
            && battery_flag != UNKNOWN_BYTE
            && (battery_flag & BATTERY_FLAG_CHARGING) != 0;
        let battery_percent = if no_battery || battery_life_percent == UNKNOWN_BYTE {
            None
        } else {
            Some(battery_life_percent.min(100))
        };
        let on_ac_power = match ac_line_status {
            0 => false,
            1 => true,
            _ => is_charging || battery_percent.is_none(),
        };
        let os_battery_saver = (system_status_flag & 0x01) != 0;

        Self {
            on_ac_power,
            battery_percent,
            is_charging,
            os_battery_saver,
        }
    }

    /// Parses a Linux-style `power_supply` directory (also used for deterministic unit tests).
    pub fn from_sysfs_dir(power_supply_dir: &Path) -> Self {
        let Ok(entries) = std::fs::read_dir(power_supply_dir) else {
            return Self::default();
        };

        let mut saw_mains = false;
        let mut mains_online = false;
        let mut battery_sum: u64 = 0;
        let mut battery_count: u64 = 0;
        let mut any_charging = false;
        let mut any_discharging = false;

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let supply_type_raw = std::fs::read_to_string(path.join("type")).unwrap_or_default();
            let supply_type = supply_type_raw.trim();

            if let Ok(scope_raw) = std::fs::read_to_string(path.join("scope")) {
                if scope_raw.trim().eq_ignore_ascii_case("device") {
                    continue;
                }
            }

            if supply_type.eq_ignore_ascii_case("mains") || supply_type.eq_ignore_ascii_case("usb")
            {
                saw_mains = true;
                if let Ok(online) = std::fs::read_to_string(path.join("online")) {
                    if online.trim() == "1" {
                        mains_online = true;
                    }
                }
            } else if supply_type.eq_ignore_ascii_case("battery") {
                if let Ok(cap_str) = std::fs::read_to_string(path.join("capacity")) {
                    if let Ok(cap) = cap_str.trim().parse::<u8>() {
                        battery_sum = battery_sum.saturating_add(u64::from(cap.min(100)));
                        battery_count = battery_count.saturating_add(1);
                    }
                }
                if let Ok(status) = std::fs::read_to_string(path.join("status")) {
                    let st = status.trim();
                    if st.eq_ignore_ascii_case("charging") || st.eq_ignore_ascii_case("full") {
                        any_charging = true;
                    } else if st.eq_ignore_ascii_case("discharging") {
                        any_discharging = true;
                    }
                }
            }
        }

        let battery_percent = battery_sum
            .checked_div(battery_count)
            .map(|avg| avg.min(100) as u8);

        let on_ac_power = if saw_mains {
            mains_online
        } else if battery_percent.is_some() {
            any_charging && !any_discharging
        } else {
            true
        };

        Self {
            on_ac_power,
            battery_percent,
            is_charging: any_charging && !any_discharging,
            os_battery_saver: false,
        }
    }
}

/// Policy determining when Singularity automatically engages Energy Saver mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnergySaverActivationPolicy {
    Off,
    AlwaysOn,
    OnBatteryOnly,
    BelowBatteryPercent(u8),
    FollowOsBatterySaver,
}

impl EnergySaverActivationPolicy {
    /// Parses a persisted policy key (e.g. `"off"`, `"on_battery"`, `"below_20"`,
    /// `"below_30"`, `"follow_os"`, `"always"`, or `"threshold:25"`).
    pub fn from_key(raw: &str) -> Option<Self> {
        let s = raw.trim().to_ascii_lowercase();
        match s.as_str() {
            "off" | "never" | "manual" => Some(Self::Off),
            "always" | "always_on" => Some(Self::AlwaysOn),
            "on_battery" | "unplugged" | "battery" => Some(Self::OnBatteryOnly),
            "follow_os" | "os" => Some(Self::FollowOsBatterySaver),
            "below_20" | "threshold" => Some(Self::BelowBatteryPercent(20)),
            "below_30" => Some(Self::BelowBatteryPercent(30)),
            "below_50" => Some(Self::BelowBatteryPercent(50)),
            _ => {
                let pct_str = s
                    .strip_prefix("threshold:")
                    .or_else(|| s.strip_prefix("below_"))?;
                let pct = pct_str.parse::<u8>().ok()?;
                if pct <= 100 {
                    Some(Self::BelowBatteryPercent(pct))
                } else {
                    None
                }
            }
        }
    }

    /// Canonical persisted key for UI & profile serialization.
    pub fn as_key(&self) -> String {
        match *self {
            Self::Off => "off".to_string(),
            Self::AlwaysOn => "always".to_string(),
            Self::OnBatteryOnly => "on_battery".to_string(),
            Self::FollowOsBatterySaver => "follow_os".to_string(),
            Self::BelowBatteryPercent(p) => format!("below_{}", p.min(100)),
        }
    }
}

/// GPU shader rendering tier adapted to power state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShaderBatteryMode {
    Full,
    Lite30Fps,
    StaticPaused,
}

/// Concrete browser adaptation directives emitted by [`PowerPolicyOrchestrator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerAdaptationDecision {
    pub energy_saver_engaged: bool,
    pub target_frame_rate_hz: u32,
    pub shader_mode: ShaderBatteryMode,
    pub background_timer_throttle_ms: u32,
    pub disable_speculative_preload: bool,
    pub freeze_timeout_seconds: u64,
    pub prefer_low_power_gpu: bool,
    pub reason: String,
}

/// Extensible contract allowing browser subsystems to adapt automatically whenever
/// [`PowerPolicyOrchestrator`] emits a new [`PowerAdaptationDecision`].
pub trait PowerPolicyReactor {
    fn apply_power_decision(&mut self, decision: &PowerAdaptationDecision);
}

/// Evaluates [`PowerTelemetry`] under [`EnergySaverActivationPolicy`] to adapt frame rate,
/// GPU shaders, timer coalescing, speculative preloading, and tab freezing aggressiveness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerPolicyOrchestrator {
    policy: EnergySaverActivationPolicy,
    ac_target_fps: u32,
    battery_target_fps: u32,
    eco_target_fps: u32,
    last_telemetry: PowerTelemetry,
}

impl Default for PowerPolicyOrchestrator {
    fn default() -> Self {
        Self::new(EnergySaverActivationPolicy::BelowBatteryPercent(20))
    }
}

impl PowerPolicyOrchestrator {
    pub fn new(policy: EnergySaverActivationPolicy) -> Self {
        Self {
            policy,
            ac_target_fps: 200,
            battery_target_fps: 60,
            eco_target_fps: 30,
            last_telemetry: PowerTelemetry::default(),
        }
    }

    pub fn set_policy(&mut self, policy: EnergySaverActivationPolicy) {
        self.policy = policy;
    }

    pub fn policy(&self) -> EnergySaverActivationPolicy {
        self.policy
    }

    pub fn set_target_fps_tiers(&mut self, ac_fps: u32, battery_fps: u32, eco_fps: u32) {
        self.ac_target_fps = ac_fps.clamp(30, 360);
        self.battery_target_fps = battery_fps.clamp(24, self.ac_target_fps);
        self.eco_target_fps = eco_fps.clamp(15, self.battery_target_fps);
    }

    pub fn target_fps_tiers(&self) -> (u32, u32, u32) {
        let ac = self.ac_target_fps.clamp(30, 360);
        let battery = self.battery_target_fps.clamp(24, ac);
        let eco = self.eco_target_fps.clamp(15, battery);
        (ac, battery, eco)
    }

    pub fn last_telemetry(&self) -> PowerTelemetry {
        self.last_telemetry
    }

    /// Samples live OS power telemetry and evaluates adaptation directives.
    pub fn refresh_and_evaluate(&mut self) -> PowerAdaptationDecision {
        let telemetry = PowerTelemetry::sample();
        self.evaluate(telemetry)
    }

    /// Evaluates adaptation directives for an explicit [`PowerTelemetry`] snapshot.
    pub fn evaluate(&mut self, mut telemetry: PowerTelemetry) -> PowerAdaptationDecision {
        telemetry.battery_percent = telemetry.battery_percent.map(|p| p.min(100));
        self.last_telemetry = telemetry;
        let (ac_fps, battery_fps, eco_fps) = self.target_fps_tiers();

        // Critical battery emergency (<= 10% discharging) always pauses shaders unless policy is Off.
        let critical_battery = !telemetry.on_ac_power
            && !telemetry.is_charging
            && telemetry.battery_percent.is_some_and(|p| p <= 10);

        if critical_battery && self.policy != EnergySaverActivationPolicy::Off {
            return PowerAdaptationDecision {
                energy_saver_engaged: true,
                target_frame_rate_hz: eco_fps,
                shader_mode: ShaderBatteryMode::StaticPaused,
                background_timer_throttle_ms: 2_000,
                disable_speculative_preload: true,
                freeze_timeout_seconds: 30,
                prefer_low_power_gpu: true,
                reason: "Critical battery level (<= 10%): pausing shaders and aggressive freezing"
                    .into(),
            };
        }

        let (engage_saver, reason) = match self.policy {
            EnergySaverActivationPolicy::Off => (false, "Energy saver disabled by user".into()),
            EnergySaverActivationPolicy::AlwaysOn => {
                (true, "Energy saver forced always-on".into())
            }
            EnergySaverActivationPolicy::OnBatteryOnly => {
                if !telemetry.on_ac_power {
                    (true, "Running on battery power".into())
                } else {
                    (false, "Connected to AC power".into())
                }
            }
            EnergySaverActivationPolicy::BelowBatteryPercent(threshold) => {
                let threshold = threshold.min(100);
                if telemetry.os_battery_saver {
                    (true, "OS battery saver active".into())
                } else if !telemetry.on_ac_power
                    && telemetry.battery_percent.is_some_and(|p| p <= threshold)
                {
                    (
                        true,
                        format!(
                            "Battery {}% at or below {}% threshold",
                            telemetry.battery_percent.unwrap_or(0),
                            threshold
                        ),
                    )
                } else {
                    (false, "Battery above energy saver threshold".into())
                }
            }
            EnergySaverActivationPolicy::FollowOsBatterySaver => {
                if telemetry.os_battery_saver {
                    (true, "Following OS battery saver".into())
                } else {
                    (false, "OS battery saver inactive".into())
                }
            }
        };

        if engage_saver {
            return PowerAdaptationDecision {
                energy_saver_engaged: true,
                target_frame_rate_hz: eco_fps,
                shader_mode: ShaderBatteryMode::Lite30Fps,
                background_timer_throttle_ms: 1_000,
                disable_speculative_preload: true,
                freeze_timeout_seconds: 45,
                prefer_low_power_gpu: true,
                reason,
            };
        }

        if !telemetry.on_ac_power {
            return PowerAdaptationDecision {
                energy_saver_engaged: false,
                target_frame_rate_hz: battery_fps,
                shader_mode: ShaderBatteryMode::Lite30Fps,
                background_timer_throttle_ms: 500,
                disable_speculative_preload: false,
                freeze_timeout_seconds: 90,
                prefer_low_power_gpu: true,
                reason: "Unplugged on battery: balanced 60Hz power profile".into(),
            };
        }

        PowerAdaptationDecision {
            energy_saver_engaged: false,
            target_frame_rate_hz: ac_fps,
            shader_mode: ShaderBatteryMode::Full,
            background_timer_throttle_ms: 100,
            disable_speculative_preload: false,
            freeze_timeout_seconds: 180,
            prefer_low_power_gpu: false,
            reason,
        }
    }
}

impl SubsystemDiagnostics for PowerPolicyOrchestrator {
    fn subsystem_name(&self) -> &'static str {
        "power_policy_orchestrator"
    }

    fn health_snapshot(&self) -> SubsystemHealthSnapshot {
        let t = self.last_telemetry;
        let (ac_fps, battery_fps, eco_fps) = self.target_fps_tiers();
        let status = if !t.on_ac_power
            && !t.is_charging
            && t.battery_percent.is_some_and(|p| p <= 10)
        {
            HealthStatus::Critical
        } else if t.os_battery_saver
            || (!t.on_ac_power && t.battery_percent.is_some_and(|p| p <= 20))
        {
            HealthStatus::Warning
        } else {
            HealthStatus::Healthy
        };
        let mut metrics = BTreeMap::new();
        metrics.insert("on_ac_power".into(), if t.on_ac_power { 1.0 } else { 0.0 });
        if let Some(pct) = t.battery_percent {
            metrics.insert("battery_percent".into(), f64::from(pct.min(100)));
        }
        metrics.insert("ac_target_fps".into(), f64::from(ac_fps));
        metrics.insert("battery_target_fps".into(), f64::from(battery_fps));
        metrics.insert("eco_target_fps".into(), f64::from(eco_fps));
        SubsystemHealthSnapshot {
            subsystem: self.subsystem_name().into(),
            status,
            item_count: 1,
            memory_bytes: None,
            metrics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sysfs_power_supply_parsing_and_policy_orchestrator() {
        let tmp = std::env::temp_dir().join(format!(
            "singularity_power_sysfs_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ac_dir = tmp.join("AC0");
        let bat_dir = tmp.join("BAT0");
        std::fs::create_dir_all(&ac_dir).unwrap();
        std::fs::create_dir_all(&bat_dir).unwrap();
        std::fs::write(ac_dir.join("type"), "Mains\n").unwrap();
        std::fs::write(ac_dir.join("online"), "0\n").unwrap();
        std::fs::write(bat_dir.join("type"), "Battery\n").unwrap();
        std::fs::write(bat_dir.join("capacity"), "18\n").unwrap();
        std::fs::write(bat_dir.join("status"), "Discharging\n").unwrap();

        let telemetry = PowerTelemetry::from_sysfs_dir(&tmp);
        let _ = std::fs::remove_dir_all(&tmp);

        assert!(!telemetry.on_ac_power);
        assert_eq!(telemetry.battery_percent, Some(18));
        assert!(!telemetry.is_charging);

        let mut orch = PowerPolicyOrchestrator::new(EnergySaverActivationPolicy::BelowBatteryPercent(20));
        let decision = orch.evaluate(telemetry);
        assert!(decision.energy_saver_engaged);
        assert_eq!(decision.shader_mode, ShaderBatteryMode::Lite30Fps);
        assert!(decision.disable_speculative_preload);
        assert_eq!(decision.target_frame_rate_hz, 30);

        // Critical battery pauses shaders statically
        let crit = orch.evaluate(PowerTelemetry {
            on_ac_power: false,
            battery_percent: Some(8),
            is_charging: false,
            os_battery_saver: false,
        });
        assert_eq!(crit.shader_mode, ShaderBatteryMode::StaticPaused);

        // On AC power enables Full shaders and max FPS
        let ac = orch.evaluate(PowerTelemetry {
            on_ac_power: true,
            battery_percent: Some(95),
            is_charging: true,
            os_battery_saver: false,
        });
        assert!(!ac.energy_saver_engaged);
        assert_eq!(ac.shader_mode, ShaderBatteryMode::Full);
        assert_eq!(ac.target_frame_rate_hz, 200);

        // Deserialized zero-FPS orchestrator clamps safely and never emits 0 Hz
        let bad_json = r#"{
            "policy": "AlwaysOn",
            "ac_target_fps": 0,
            "battery_target_fps": 0,
            "eco_target_fps": 0,
            "last_telemetry": {
                "on_ac_power": false,
                "battery_percent": 250,
                "is_charging": false,
                "os_battery_saver": false
            }
        }"#;
        let mut bad_orch: PowerPolicyOrchestrator = serde_json::from_str(bad_json).unwrap();
        let safe_decision = bad_orch.evaluate(PowerTelemetry {
            on_ac_power: false,
            battery_percent: Some(250),
            is_charging: false,
            os_battery_saver: false,
        });
        assert!(safe_decision.target_frame_rate_hz >= 15);
        assert_eq!(bad_orch.last_telemetry().battery_percent, Some(100));
        assert_eq!(bad_orch.health_snapshot().subsystem, "power_policy_orchestrator");
    }

    #[test]
    fn test_windows_power_status_parsing_and_policy_keys() {
        // Desktop PC on AC with no battery (BATTERY_FLAG_NO_BATTERY = 0x80, pct = 255)
        let desktop = PowerTelemetry::from_windows_power_status(1, 0x80, 255, 0);
        assert!(desktop.on_ac_power);
        assert_eq!(desktop.battery_percent, None);
        assert!(!desktop.is_charging);
        assert!(!desktop.os_battery_saver);

        // Laptop on battery at 18% with Windows Battery Saver active
        let laptop_eco = PowerTelemetry::from_windows_power_status(0, 0x02, 18, 1);
        assert!(!laptop_eco.on_ac_power);
        assert_eq!(laptop_eco.battery_percent, Some(18));
        assert!(!laptop_eco.is_charging);
        assert!(laptop_eco.os_battery_saver);

        // Laptop charging on AC at 72% (BATTERY_FLAG_CHARGING = 0x08)
        let laptop_charging = PowerTelemetry::from_windows_power_status(1, 0x09, 72, 0);
        assert!(laptop_charging.on_ac_power);
        assert_eq!(laptop_charging.battery_percent, Some(72));
        assert!(laptop_charging.is_charging);
        assert!(!laptop_charging.os_battery_saver);

        // Clamping out-of-range battery percentage & unknown AC fallback
        let clamped = PowerTelemetry::from_windows_power_status(255, 0x00, 140, 0);
        assert!(!clamped.on_ac_power);
        assert_eq!(clamped.battery_percent, Some(100));

        // Policy key round-trips
        assert_eq!(
            EnergySaverActivationPolicy::from_key("on_battery"),
            Some(EnergySaverActivationPolicy::OnBatteryOnly)
        );
        assert_eq!(
            EnergySaverActivationPolicy::from_key("below_20"),
            Some(EnergySaverActivationPolicy::BelowBatteryPercent(20))
        );
        assert_eq!(
            EnergySaverActivationPolicy::from_key("threshold:35"),
            Some(EnergySaverActivationPolicy::BelowBatteryPercent(35))
        );
        assert_eq!(
            EnergySaverActivationPolicy::from_key("follow_os"),
            Some(EnergySaverActivationPolicy::FollowOsBatterySaver)
        );
        assert_eq!(
            EnergySaverActivationPolicy::from_key("manual"),
            Some(EnergySaverActivationPolicy::Off)
        );
        assert_eq!(EnergySaverActivationPolicy::from_key("below_101"), None);
        assert_eq!(
            EnergySaverActivationPolicy::BelowBatteryPercent(20).as_key(),
            "below_20"
        );
    }
}
