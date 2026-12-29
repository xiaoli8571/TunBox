use md5::{Digest, Md5};

/// The GUID sing-tun `611d83b7` requests for an adapter of this name (`tun_windows.go:763-769`).
/// Windows files the adapter's network profile and interface-bound settings under it, and wintun
/// takes a random one unless asked.
pub(super) fn of_name(name: &str) -> u128 {
    let digest = Md5::new()
        .chain_update("wintun")
        .chain_update(name)
        .finalize();
    // The digest is a GUID's memory image, whose first three fields are little-endian.
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = <[u8; 16]>::from(digest);
    u128::from_be_bytes([d, c, b, a, f, e, h, g, i, j, k, l, m, n, o, p])
}

#[cfg(test)]
mod tests {
    use super::of_name;

    #[test]
    fn a_name_has_the_guid_mihomo_and_sing_box_give_it() {
        assert_eq!(of_name("FlClash"), 0x2286e5b6_f5cc_5742_5aac_1c11cd3f4c2a);
        assert_eq!(of_name("Meta"), 0x0afd3ed9_02c8_0811_124d_1682118b6574);
        assert_eq!(of_name("tun0"), 0x0dccc63e_5622_3880_1e09_7cc9c46ad7b4);
    }
}
