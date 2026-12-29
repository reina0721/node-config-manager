use crate::exec::HostProcessRunner;
use nodectl_contracts::ports::{CommandSpec, ProcessRunner, SystemdPort, UnitStatus};
use nodectl_kernel::DomainError;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default)]
pub struct HostSystemd {
    runner: HostProcessRunner,
}

impl HostSystemd {
    pub const fn new() -> Self {
        Self {
            runner: HostProcessRunner,
        }
    }

    fn systemctl(&self, args: &[&str]) -> Result<String, DomainError> {
        let out = self
            .runner
            .run(&CommandSpec::new("systemctl", args.iter().copied()))?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl SystemdPort for HostSystemd {
    fn daemon_reload(&self) -> Result<(), DomainError> {
        self.systemctl(&["daemon-reload"])?;
        Ok(())
    }

    fn status(&self, unit: &str) -> Result<UnitStatus, DomainError> {
        let raw = self.systemctl(&[
            "show",
            unit,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "MainPID",
        ])?;
        let fields: BTreeMap<&str, &str> = raw.lines().filter_map(|l| l.split_once('=')).collect();
        Ok(UnitStatus {
            name: unit.to_owned(),
            load_state: fields.get("LoadState").copied().unwrap_or("unknown").into(),
            active_state: fields
                .get("ActiveState")
                .copied()
                .unwrap_or("unknown")
                .into(),
            sub_state: fields.get("SubState").copied().unwrap_or("unknown").into(),
            main_pid: fields
                .get("MainPID")
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|&pid| pid > 0),
        })
    }

    fn restart(&self, unit: &str) -> Result<(), DomainError> {
        self.systemctl(&["restart", unit])?;
        Ok(())
    }

    fn reload(&self, unit: &str) -> Result<(), DomainError> {
        self.systemctl(&["reload", unit])?;
        Ok(())
    }

    fn stop(&self, unit: &str) -> Result<(), DomainError> {
        self.systemctl(&["stop", unit])?;
        Ok(())
    }

    fn enable(&self, unit: &str) -> Result<(), DomainError> {
        self.systemctl(&["enable", unit])?;
        Ok(())
    }

    fn disable(&self, unit: &str) -> Result<(), DomainError> {
        self.systemctl(&["disable", unit])?;
        Ok(())
    }
}
