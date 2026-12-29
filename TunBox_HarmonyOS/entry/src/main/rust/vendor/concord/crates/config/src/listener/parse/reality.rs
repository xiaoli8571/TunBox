use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use super::super::{RealityLimit, RealityServer};
use super::{R, skip};
use crate::error::Result;
use crate::lenient::Fields;

/// Go's `base64.RawURLEncoding`, which takes stray bits past the last byte.
const RAW_URL: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// `reality-config` (`listener/inbound/reality.go`), served only with a private key
/// (`listener/sing_vless/server.go:131`); its check is `reality.Config.Build`'s
/// (`listener/reality/reality.go:37-86`).
pub(super) fn reality(f: &mut Fields<'_>) -> Result<Option<R<RealityServer>>> {
    let Some(mut block) = f.sub("reality-config")? else {
        return Ok(None);
    };
    let dest = block.string("dest")?;
    let private_key = block.string("private-key")?;
    let short_ids = block.strings("short-id")?;
    let server_names = block.strings("server-names")?;
    let max_time_difference = block.loose::<i64>("max-time-difference", 0)?;
    let proxy = block.string("proxy")?;
    let upload = limit(&mut block, "limit-fallback-upload")?;
    let download = limit(&mut block, "limit-fallback-download")?;
    block.finish()?;
    if private_key.is_empty() {
        return Ok(None);
    }
    Ok(Some(checked(
        dest,
        &private_key,
        &short_ids,
        server_names,
        max_time_difference,
        proxy,
        [upload, download],
    )))
}

fn checked(
    dest: String,
    private_key: &str,
    short_ids: &[String],
    server_names: Vec<String>,
    max_time_difference: i64,
    proxy: String,
    [upload, download]: [RealityLimit; 2],
) -> R<RealityServer> {
    let private_key = match RAW_URL.decode(private_key) {
        Ok(key) => key,
        Err(err) => return skip(format!("decode private key: {err}")),
    };
    let Ok(private_key) = <[u8; 32]>::try_from(private_key) else {
        return skip("invalid private key");
    };
    let mut ids = Vec::with_capacity(short_ids.len());
    for (index, text) in short_ids.iter().enumerate() {
        let mut id = [0; 8];
        if text.len() / 2 > 8 {
            return skip(format!("invalid short_id[{index}]: {text}"));
        }
        let bytes = match hex::decode(text) {
            Ok(bytes) => bytes,
            Err(err) => return skip(format!("decode short_id[{index}] '{text}': {err}")),
        };
        id.iter_mut()
            .zip(bytes)
            .for_each(|(slot, byte)| *slot = byte);
        ids.push(id);
    }
    if max_time_difference < 0 {
        return skip("reality: a negative max-time-difference lets no client in");
    }
    for (name, limit) in [("upload", &upload), ("download", &download)] {
        let over = [
            limit.after_bytes,
            limit.bytes_per_sec,
            limit.burst_bytes_per_sec,
        ]
        .into_iter()
        .any(|value| i64::try_from(value).is_err());
        if over {
            return skip(format!(
                "reality: limit-fallback-{name} takes values below 2^63"
            ));
        }
    }
    Ok(RealityServer {
        dest,
        private_key,
        short_ids: ids,
        server_names,
        max_time_difference_us: max_time_difference.unsigned_abs(),
        proxy,
        limit_fallback_upload: upload,
        limit_fallback_download: download,
    })
}

fn limit(f: &mut Fields<'_>, key: &str) -> Result<RealityLimit> {
    let Some(mut block) = f.sub(key)? else {
        return Ok(RealityLimit::default());
    };
    let limit = RealityLimit {
        after_bytes: block.u64("after-bytes")?,
        bytes_per_sec: block.u64("bytes-per-sec")?,
        burst_bytes_per_sec: block.u64("burst-bytes-per-sec")?,
    };
    block.finish()?;
    Ok(limit)
}
