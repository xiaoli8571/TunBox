//! A missing file is [`GeoError::Missing`] from `ensure` and `site_slot`
//! (where mihomo downloads it); until loaded, rules that need it do not match.

pub(crate) mod dat;
mod mmdb;
mod regexes;

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Seek};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use arc_swap::{ArcSwap, ArcSwapOption};
use concord_common::addr::unmap;
use concord_common::budget::DEFAULT_GEO_LIMIT;
use concord_common::sync::lock;

pub use dat::{DatError, SiteMatcher};
pub use mmdb::AsnRecord;

use dat::MatchPolarity;
use mmdb::{AsnDb, IpDb, Source};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GeoFile {
    Mmdb,
    Asn,
    GeoSite,
}

impl GeoFile {
    pub const ALL: [GeoFile; 3] = [GeoFile::Mmdb, GeoFile::Asn, GeoFile::GeoSite];

    /// The name the control surface and events use.
    pub fn kind(self) -> &'static str {
        match self {
            GeoFile::Mmdb => "MMDB",
            GeoFile::Asn => "ASN",
            GeoFile::GeoSite => "GEOSITE",
        }
    }

    pub fn from_kind(kind: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|file| file.kind() == kind)
    }

    /// As mihomo's update errors name it.
    pub fn label(self) -> &'static str {
        match self {
            GeoFile::Mmdb | GeoFile::Asn => self.kind(),
            GeoFile::GeoSite => "GeoSite",
        }
    }

    fn candidates(self) -> &'static [&'static str] {
        match self {
            GeoFile::Mmdb => &["Country.mmdb", "geoip.db", "geoip.metadb", "GEOIP.metadb"],
            GeoFile::Asn => &["ASN.mmdb"],
            GeoFile::GeoSite => &["GeoSite.dat", "GEOSITE.dat"],
        }
    }

    fn default_name(self) -> &'static str {
        match self {
            GeoFile::Mmdb => "geoip.metadb",
            GeoFile::Asn => "ASN.mmdb",
            GeoFile::GeoSite => "GeoSite.dat",
        }
    }
}

impl fmt::Display for GeoFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GeoFile::Mmdb => "MMDB",
            GeoFile::Asn => "ASN.mmdb",
            GeoFile::GeoSite => "GeoSite.dat",
        })
    }
}

#[derive(Clone, Debug)]
pub enum GeoError {
    Missing {
        file: GeoFile,
        path: PathBuf,
    },
    InvalidMmdb {
        file: GeoFile,
        source: Arc<dyn std::error::Error + Send + Sync>,
    },
    InvalidSite {
        source: Arc<DatError>,
    },
    Load(String),
    DecodeSite {
        file: String,
        source: Arc<DatError>,
    },
}

impl GeoError {
    /// Returns the corrupted geo file to replace when an error signals an invalid database.
    pub fn invalid_file(&self) -> Option<GeoFile> {
        match self {
            GeoError::InvalidMmdb { file, .. } => Some(*file),
            GeoError::InvalidSite { .. } => Some(GeoFile::GeoSite),
            GeoError::Missing { .. } | GeoError::Load(_) | GeoError::DecodeSite { .. } => None,
        }
    }
}

impl fmt::Display for GeoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GeoError::Missing { file, path } => write!(f, "can't find {file}: {}", path.display()),
            GeoError::InvalidMmdb { file, source } => write!(f, "{file} invalid: {source}"),
            GeoError::InvalidSite { source } => write!(f, "GeoSite.dat invalid: {source}"),
            GeoError::Load(message) => f.write_str(message),
            GeoError::DecodeSite { file, source } => {
                write!(
                    f,
                    "failed to decode geodata file: {file}, base error: {source}"
                )
            }
        }
    }
}

impl std::error::Error for GeoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GeoError::InvalidMmdb { source, .. } => Some(source.as_ref()),
            GeoError::InvalidSite { source } | GeoError::DecodeSite { source, .. } => {
                Some(source.as_ref())
            }
            GeoError::Missing { .. } | GeoError::Load(_) => None,
        }
    }
}

impl PartialEq for GeoError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (GeoError::Missing { file: a, path: pa }, GeoError::Missing { file: b, path: pb }) => {
                a == b && pa == pb
            }
            (
                GeoError::InvalidMmdb {
                    file: a,
                    source: sa,
                },
                GeoError::InvalidMmdb {
                    file: b,
                    source: sb,
                },
            ) => a == b && sa.to_string() == sb.to_string(),
            (GeoError::InvalidSite { source: sa }, GeoError::InvalidSite { source: sb }) => {
                sa.to_string() == sb.to_string()
            }
            (GeoError::Load(a), GeoError::Load(b)) => a == b,
            (
                GeoError::DecodeSite {
                    file: a,
                    source: sa,
                },
                GeoError::DecodeSite {
                    file: b,
                    source: sb,
                },
            ) => a == b && sa.to_string() == sb.to_string(),
            _ => false,
        }
    }
}

impl Eq for GeoError {}

pub struct SiteSlot {
    matcher: ArcSwap<SiteMatcher>,
}

impl SiteSlot {
    pub fn matches(&self, host: &str) -> bool {
        self.matcher.load().matches(host)
    }

    pub fn count(&self) -> usize {
        self.matcher.load().count()
    }
}

/// Single file-opening strategy for [`GeoStore`], covering both streaming file handles
/// (`GeoSite.dat`) and bounded byte/mapping opens (`MMDB`/`ASN`).
pub trait GeoOpener: Send + Sync {
    fn open_file(&self, path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::File::open(path)
    }

    fn open_bytes(&self, path: &Path) -> std::io::Result<Box<dyn AsRef<[u8]> + Send + Sync>> {
        let mut file = self.open_file(path)?;
        concord_common::budget::read_to_vec_bounded(&mut file, DEFAULT_GEO_LIMIT)
            .map(|bytes| Box::new(bytes) as Box<dyn AsRef<[u8]> + Send + Sync>)
    }
}

struct DefaultGeoOpener;

impl GeoOpener for DefaultGeoOpener {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GeoMemory {
    pub ip_source_bytes: Option<usize>,
    pub asn_source_bytes: Option<usize>,
    pub sites: Option<(usize, u64)>,
}

pub struct GeoStore {
    opener: ArcSwap<Arc<dyn GeoOpener>>,
    dir: ArcSwap<PathBuf>,
    mmdb: ArcSwapOption<IpDb>,
    asn: ArcSwapOption<AsnDb>,
    /// The configs hold the slots: a category is in use while one of them does.
    sites: Mutex<HashMap<String, Weak<SiteSlot>>>,
}

impl GeoStore {
    pub fn memory_usage(&self) -> GeoMemory {
        GeoMemory {
            ip_source_bytes: self.mmdb.load().as_ref().map(|db| db.source_bytes),
            asn_source_bytes: self.asn.load().as_ref().map(|db| db.source_bytes),
            sites: self.site_memory(),
        }
    }

    fn site_memory(&self) -> Option<(usize, u64)> {
        // Publication holds this same lock across all slots. Pin the matchers before releasing it.
        let matchers: Vec<_> = self
            .sites
            .try_lock()
            .ok()?
            .values()
            .filter_map(Weak::upgrade)
            .map(|slot| slot.matcher.load_full())
            .collect();
        let bytes = matchers.iter().try_fold(0u64, |sum, matcher| {
            sum.checked_add(matcher.heap_bytes() as u64)
        })?;
        Some((matchers.len(), bytes))
    }

    pub fn new(dir: impl Into<PathBuf>) -> GeoStore {
        let default: Arc<dyn GeoOpener> = Arc::new(DefaultGeoOpener);
        GeoStore {
            opener: ArcSwap::from_pointee(default),
            dir: ArcSwap::from_pointee(dir.into()),
            mmdb: ArcSwapOption::empty(),
            asn: ArcSwapOption::empty(),
            sites: Mutex::default(),
        }
    }

    /// How database files are opened; the default opens via `std::fs::File` and reads boundedly.
    pub fn with_opener(self, opener: impl GeoOpener + 'static) -> GeoStore {
        self.set_opener(opener);
        self
    }

    pub fn set_opener(&self, opener: impl GeoOpener + 'static) {
        let opener: Arc<dyn GeoOpener> = Arc::new(opener);
        self.opener.store(Arc::new(opener));
    }

    pub fn dir(&self) -> PathBuf {
        (**self.dir.load()).clone()
    }

    /// The store outlives configs, and the home directory arrives after it exists.
    pub fn set_dir(&self, dir: impl Into<PathBuf>) {
        self.dir.store(Arc::new(dir.into()));
    }

    pub fn path(&self, file: GeoFile) -> PathBuf {
        let dir = self.dir.load_full();
        let mut names: Vec<String> = std::fs::read_dir(dir.as_path())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        let found = names.into_iter().find(|name| {
            file.candidates()
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        });
        dir.join(found.as_deref().unwrap_or(file.default_name()))
    }

    fn existing(&self, file: GeoFile) -> Result<PathBuf, GeoError> {
        let path = self.path(file);
        if path.is_file() {
            Ok(path)
        } else {
            Err(GeoError::Missing { file, path })
        }
    }

    pub fn exists(&self, file: GeoFile) -> bool {
        self.path(file).is_file()
    }

    /// Validates a downloaded MMDB or ASN database before it replaces a file in use.
    pub fn validate_mmdb(file: GeoFile, bytes: &[u8]) -> Result<(), GeoError> {
        IpDb::validate(bytes).map_err(|message| mmdb::invalid(file, message))
    }

    /// Puts `candidate` in place of `GeoSite.dat` through `replace` once every category in use
    /// is built from it. Building leaves the registry free; it is held from the look that finds
    /// nothing first asked for meanwhile until the matchers are published, so that none is read
    /// from the old file and then missed.
    pub fn replace_sites<R: Read + Seek, E>(
        &self,
        mut candidate: R,
        replace: impl FnOnce() -> Result<(), E>,
    ) -> Result<Result<(), E>, GeoError> {
        check_sites(&mut candidate)?;
        let mut built = HashMap::new();
        loop {
            let sites = self.lock();
            let unbuilt = unbuilt(&sites, &built);
            if unbuilt.is_empty() {
                return Ok(replace().map(|()| publish(&sites, built)));
            }
            drop(sites);
            build(&mut candidate, unbuilt, &mut built)?;
        }
    }

    /// Whether anything has asked for this resource, so it is worth keeping fresh.
    pub fn in_use(&self, file: GeoFile) -> bool {
        match file {
            GeoFile::Mmdb => self.mmdb.load().is_some(),
            GeoFile::Asn => self.asn.load().is_some(),
            GeoFile::GeoSite => self.lock().values().any(|slot| slot.strong_count() > 0),
        }
    }

    pub fn reload(&self, file: GeoFile) -> Result<(), GeoError> {
        match file {
            GeoFile::Mmdb => {
                let path = self.existing(file)?;
                let source = self.open_source(&path, file)?;
                let db = IpDb::from_source(source).map_err(|m| mmdb::invalid(file, m))?;
                self.mmdb.store(Some(Arc::new(db)));
                Ok(())
            }
            GeoFile::Asn => {
                let path = self.existing(file)?;
                let source = self.open_source(&path, file)?;
                let db = AsnDb::from_source(source).map_err(|m| mmdb::invalid(file, m))?;
                self.asn.store(Some(Arc::new(db)));
                Ok(())
            }
            GeoFile::GeoSite => {
                // Opened under the registry: an install can replace the file until then.
                let sites = self.lock();
                let mut installed = self.open_sites()?;
                check_sites(&mut installed)?;
                let mut built = HashMap::new();
                build(&mut installed, unbuilt(&sites, &built), &mut built)?;
                publish(&sites, built);
                Ok(())
            }
        }
    }

    fn open_source(&self, path: &Path, file: GeoFile) -> Result<Source, GeoError> {
        (**self.opener.load())
            .open_bytes(path)
            .map(Source::new)
            .map_err(|err| mmdb::invalid_io(file, err))
    }

    pub fn ensure(&self, file: GeoFile) -> Result<(), GeoError> {
        let loaded = match file {
            GeoFile::Mmdb => self.mmdb.load().is_some(),
            GeoFile::Asn => self.asn.load().is_some(),
            GeoFile::GeoSite => {
                self.existing(file)?;
                return Ok(());
            }
        };
        if loaded { Ok(()) } else { self.reload(file) }
    }

    pub fn has_country(&self, ip: IpAddr, country: &str) -> bool {
        self.mmdb
            .load()
            .as_ref()
            .is_some_and(|db| db.any_code(ip, |code| code == country))
    }

    pub fn country_codes(&self, ip: IpAddr) -> Vec<String> {
        let ip = unmap(ip);
        let mut codes = Vec::new();
        if let Some(db) = self.mmdb.load().as_ref() {
            db.any_code(ip, |code| {
                codes.push(code.to_string());
                false
            });
        }
        codes
    }

    pub fn asn_is(&self, ip: IpAddr, asn: &str) -> bool {
        let ip = unmap(ip);
        self.asn
            .load()
            .as_ref()
            .is_some_and(|db| db.asn_is(ip, asn))
    }

    pub fn has_asn(&self) -> bool {
        self.asn.load().is_some()
    }

    pub fn asn(&self, ip: IpAddr) -> Option<AsnRecord> {
        let ip = unmap(ip);
        self.asn.load().as_ref().and_then(|db| db.lookup(ip))
    }

    pub fn site_slot(&self, code: &str) -> Result<Arc<SiteSlot>, GeoError> {
        let key = code.to_lowercase();
        let mut sites = self.lock();
        if let Some(slot) = sites.get(&key).and_then(Weak::upgrade) {
            return Ok(slot);
        }
        let matcher = self.load_site(&key)?;
        let slot = Arc::new(SiteSlot {
            matcher: ArcSwap::from_pointee(matcher),
        });
        sites.retain(|_, slot| slot.strong_count() > 0);
        sites.insert(key, Arc::downgrade(&slot));
        Ok(slot)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Weak<SiteSlot>>> {
        lock(&self.sites)
    }

    fn open_sites(&self) -> Result<std::fs::File, GeoError> {
        let path = self.existing(GeoFile::GeoSite)?;
        (**self.opener.load())
            .open_file(&path)
            .map_err(|err| decode_error(&path, &format!("failed to open file: {err}")))
    }

    fn load_site(&self, spec: &str) -> Result<SiteMatcher, GeoError> {
        let path = self.path(GeoFile::GeoSite);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        site_matcher(spec, name, || self.open_sites())
    }
}

fn check_sites<R: Read + Seek>(candidate: &mut R) -> Result<(), GeoError> {
    dat::validate_site_reader(candidate, "cn", DEFAULT_GEO_LIMIT).map_err(|err| {
        GeoError::InvalidSite {
            source: Arc::new(err),
        }
    })
}

fn unbuilt(
    sites: &HashMap<String, Weak<SiteSlot>>,
    built: &HashMap<String, SiteMatcher>,
) -> Vec<String> {
    sites
        .iter()
        .filter(|(spec, slot)| slot.strong_count() > 0 && !built.contains_key(*spec))
        .map(|(spec, _)| spec.clone())
        .collect()
}

fn build<R: Read + Seek>(
    candidate: &mut R,
    specs: Vec<String>,
    built: &mut HashMap<String, SiteMatcher>,
) -> Result<(), GeoError> {
    for spec in specs {
        let candidate = &mut *candidate;
        let matcher = site_matcher(&spec, GeoFile::GeoSite.default_name(), move || {
            candidate
                .rewind()
                .map_err(|err| GeoError::Load(err.to_string()))?;
            Ok(candidate)
        })?;
        built.insert(spec, matcher);
    }
    Ok(())
}

fn publish(sites: &HashMap<String, Weak<SiteSlot>>, mut built: HashMap<String, SiteMatcher>) {
    for (spec, slot) in sites {
        if let Some(slot) = slot.upgrade()
            && let Some(matcher) = built.remove(spec)
        {
            slot.matcher.store(Arc::new(matcher));
        }
    }
}

fn site_matcher<R: Read + Seek>(
    spec: &str,
    file: &str,
    open: impl FnOnce() -> Result<R, GeoError>,
) -> Result<SiteMatcher, GeoError> {
    let (polarity, spec) = match spec.strip_prefix('!') {
        Some(rest) => (MatchPolarity::Negated, rest),
        None => (MatchPolarity::Positive, spec),
    };
    if spec.is_empty() {
        return Err(GeoError::Load(
            "country code could not be empty".to_string(),
        ));
    }
    let mut parts = spec.split('@');
    let list = parts.next().unwrap_or_default().trim();
    let attrs: Vec<String> = parts
        .map(|attr| attr.trim().to_lowercase())
        .filter(|attr| !attr.is_empty())
        .collect();
    if list.is_empty() {
        return Err(GeoError::Load(format!("empty listname in rule: {spec}")));
    }
    dat::load_site_file(open()?, list, &attrs, polarity, DEFAULT_GEO_LIMIT).map_err(|source| {
        GeoError::DecodeSite {
            file: file.to_string(),
            source: Arc::new(source),
        }
    })
}

fn decode_error(path: &Path, base: &str) -> GeoError {
    GeoError::Load(format!(
        "failed to decode geodata file: {}, base error: {base}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
    ))
}

#[cfg(test)]
pub(crate) mod test_mmdb;
#[cfg(test)]
mod tests;
