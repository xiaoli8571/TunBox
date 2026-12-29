use crate::Map;
use crate::error::{ConfigError, Result};
use crate::keys::{default_number, ntp_defaults};
use crate::lenient::{Fields, Ignored, MihomoType};
use crate::shape::Judge;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NtpConfig {
    pub enable: bool,
    pub server: String,
    pub port: u16,
    pub interval: u32,
    pub dialer_proxy: String,
    pub write_to_system: bool,
}

impl NtpConfig {
    pub fn from_map(map: &Map) -> Result<NtpConfig> {
        Ok(NtpConfig::read(map)?.0)
    }

    /// A number out of range takes its default, returned as a note.
    pub fn read(map: &Map) -> Result<(NtpConfig, Vec<Ignored>)> {
        NtpFields::decode(map, true)?.build()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NtpFields {
    ntp: NtpConfig,
    deferred: Option<ConfigError>,
    notes: Vec<Ignored>,
}

impl NtpFields {
    pub fn decode(map: &Map, as_written: bool) -> Result<NtpFields> {
        let defaults = ntp_defaults();
        let mut f = Fields::new(map, "ntp", false);
        let mut judge = Judge::new("ntp", map, as_written);
        let (plain, int) = (MihomoType::Plain, MihomoType::INT);
        let ntp = NtpConfig {
            enable: judge.read(&mut f, "enable", plain, Fields::boolean)?,
            server: judge.read(&mut f, "server", plain, Fields::string)?,
            port: judge.read(&mut f, "port", int, |f, key| {
                f.loose(key, default_number(&defaults, key))
            })?,
            interval: judge.read(&mut f, "interval", int, |f, key| {
                f.loose(key, default_number(&defaults, key))
            })?,
            dialer_proxy: judge.read(&mut f, "dialer-proxy", plain, Fields::string)?,
            write_to_system: judge.read(&mut f, "write-to-system", plain, Fields::boolean)?,
        };
        Ok(NtpFields {
            ntp,
            deferred: judge.finish(),
            notes: f.take_ignored(),
        })
    }

    pub fn build(self) -> Result<(NtpConfig, Vec<Ignored>)> {
        match self.deferred {
            Some(err) => Err(err),
            None => Ok((self.ntp, self.notes)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ntp_defaults;

    #[test]
    fn defaults() {
        let ntp = NtpConfig::from_map(&ntp_defaults()).unwrap();
        assert_eq!(
            (ntp.server.as_str(), ntp.port, ntp.interval),
            ("time.apple.com", 123, 30)
        );
        assert!(!ntp.enable && !ntp.write_to_system);
    }
}
