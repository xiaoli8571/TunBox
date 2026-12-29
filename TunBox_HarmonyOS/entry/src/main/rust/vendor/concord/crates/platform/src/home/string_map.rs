use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;

use super::HomeDir;

type Values = HashMap<String, String>;

struct State {
    values: Values,
    size: usize,
    dirty: bool,
}

/// A map of string pairs kept as one private JSON file.
pub struct StringMapFile {
    home: Arc<HomeDir>,
    // Held from the copy of the values to the rename, so the copy that lands last is the newest.
    target: Mutex<PathBuf>,
    state: Mutex<State>,
    limit: usize,
}

impl StringMapFile {
    pub fn open(home: Arc<HomeDir>, name: &str, limit: usize) -> io::Result<Self> {
        let target = home.join(name);
        let values: Values = match home.read(&target) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                tracing::warn!("invalid string map in {name}, starting empty");
                Values::new()
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Values::new(),
            Err(err) => return Err(err),
        };
        let size = values
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        Ok(Self {
            home,
            target: Mutex::new(target),
            state: Mutex::new(State {
                values,
                size,
                dirty: false,
            }),
            limit,
        })
    }

    pub fn get(&self, key: &str) -> Option<String> {
        lock(&self.state).values.get(key).cloned()
    }

    pub fn entries(&self) -> HashMap<String, String> {
        lock(&self.state).values.clone()
    }

    /// Returns false when the live keys and values would exceed the configured limit.
    pub fn update(&self, key: &str, value: Option<&str>) -> bool {
        let mut state = lock(&self.state);
        let old = state.values.get(key);
        if old.map(String::as_str) == value {
            return true;
        }
        let size = state.size - old.map_or(0, |v| key.len() + v.len())
            + value.map_or(0, |v| key.len() + v.len());
        if value.is_some() && size > self.limit {
            return false;
        }
        match value {
            Some(value) => {
                state.values.insert(key.to_owned(), value.to_owned());
            }
            None => {
                state.values.remove(key);
            }
        }
        state.size = size;
        state.dirty = true;
        true
    }

    pub fn dirty(&self) -> bool {
        lock(&self.state).dirty
    }

    pub fn flush(&self) -> io::Result<()> {
        let target = lock(&self.target);
        let bytes = {
            let mut state = lock(&self.state);
            if !state.dirty {
                return Ok(());
            }
            state.dirty = false;
            serde_json::to_vec(&state.values).expect("strings serialize")
        };
        let written = self.home.write_private(&*target, &bytes);
        if written.is_err() {
            lock(&self.state).dirty = true;
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(home: &Arc<HomeDir>) -> StringMapFile {
        StringMapFile::open(home.clone(), "map", 1024).unwrap()
    }

    #[test]
    fn same_value_keeps_the_previous_dirty_state() {
        let dir = tempfile::tempdir().unwrap();
        let file = open(&Arc::new(HomeDir::new(dir.path())));
        assert!(file.update("k", Some("v")));
        assert!(file.update("k", Some("v")));
        assert!(file.dirty());
        file.flush().unwrap();
        assert!(file.update("k", Some("v")));
        assert!(!file.dirty());
    }

    #[test]
    fn a_failed_write_is_retried_with_the_latest_values() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let file = open(&home);
        assert!(file.update("a", Some("one")));
        std::fs::create_dir(dir.path().join("map")).unwrap();
        assert!(file.flush().is_err());
        assert!(file.dirty());
        assert!(file.update("a", Some("two")));
        std::fs::remove_dir(dir.path().join("map")).unwrap();
        file.flush().unwrap();
        assert_eq!(open(&home).entries(), file.entries());
    }

    #[test]
    fn a_cut_or_framed_file_opens_empty_and_is_replaced_by_the_next_write() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        for bytes in [&br#"{"a":"one"#[..], b"CMS1\x02\0\0\0\0\0\0\0{}"] {
            std::fs::write(dir.path().join("map"), bytes).unwrap();
            let file = open(&home);
            assert!(file.entries().is_empty());
            assert!(file.update("b", Some("two")));
            file.flush().unwrap();
            assert_eq!(open(&home).entries(), file.entries());
        }
    }
}
