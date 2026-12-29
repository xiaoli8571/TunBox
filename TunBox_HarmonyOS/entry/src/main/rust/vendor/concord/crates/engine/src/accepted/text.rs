//! Values whose types have no serde of their own, saved as the text they read from: one that no
//! longer reads makes the header damaged.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(super) trait Text: Sized {
    fn read(text: &str) -> Option<Self>;
    fn write(&self) -> String;
}

impl Text for concord_common::TunnelMode {
    fn read(text: &str) -> Option<Self> {
        Self::parse(text)
    }
    fn write(&self) -> String {
        self.as_str().to_owned()
    }
}

impl Text for concord_common::LogLevel {
    fn read(text: &str) -> Option<Self> {
        Self::parse(text)
    }
    fn write(&self) -> String {
        self.as_str().to_owned()
    }
}

impl Text for concord_common::FindProcessMode {
    fn read(text: &str) -> Option<Self> {
        Self::parse(text)
    }
    fn write(&self) -> String {
        self.as_str().to_owned()
    }
}

impl Text for concord_common::TestUrl {
    fn read(text: &str) -> Option<Self> {
        Self::new(text)
    }
    fn write(&self) -> String {
        (**self).to_owned()
    }
}

impl Text for concord_config::net::IpCidr {
    fn read(text: &str) -> Option<Self> {
        Self::parse(text)
    }
    fn write(&self) -> String {
        self.to_string()
    }
}

fn read<T: Text, E: serde::de::Error>(text: &str) -> Result<T, E> {
    T::read(text).ok_or_else(|| E::custom(format!("{text:?} does not read")))
}

pub(super) fn serialize<T: Text, S: Serializer>(
    value: &Option<T>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value.as_ref().map(T::write).serialize(serializer)
}

pub(super) fn deserialize<'de, T: Text, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|text| read(&text))
        .transpose()
}

pub(super) mod list {
    use super::*;

    pub(in super::super) fn serialize<T: Text, S: Serializer>(
        values: &Option<Vec<T>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        values
            .as_ref()
            .map(|values| values.iter().map(T::write).collect::<Vec<_>>())
            .serialize(serializer)
    }

    pub(in super::super) fn deserialize<'de, T: Text, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<T>>, D::Error> {
        Option::<Vec<String>>::deserialize(deserializer)?
            .map(|texts| texts.iter().map(|text| read(text)).collect())
            .transpose()
    }
}
