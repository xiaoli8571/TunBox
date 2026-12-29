//! Pure-slice, zero-allocation, zero-I/O, zero-crypto TLS record/handshake framing
//! and bounded ClientHello / extension parsers shared across TLS, transport, MITM,
//! and traffic sniffing.

pub const RECORD_HEADER_LEN: usize = 5;
pub const RECORD_TYPE_HANDSHAKE: u8 = 0x16;
pub const MAX_TLS_PLAINTEXT: usize = 16_384;
pub const HANDSHAKE_HEADER_LEN: usize = 4;
pub const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 1;
pub const MAX_HANDSHAKE_MESSAGE: usize = 65_536;
pub const RANDOM_LEN: usize = 32;
pub const MAX_SESSION_ID_LEN: usize = 32;
pub const EXT_SERVER_NAME: u16 = 0;
pub const SNI_HOST_NAME: u8 = 0;

/// Zero-allocation truncation marker for bounded TLS wire readers and iterators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Truncated;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientHelloError {
    NotClientHello,
    Truncated,
    TrailingBytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SniffClientHelloError {
    NeedAtLeast(usize),
    NotClientHello,
    NoServerName,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    pub content_type: u8,
    pub major_version: u8,
    pub minor_version: u8,
    pub length: usize,
}

impl RecordHeader {
    pub fn parse(data: &[u8]) -> Result<(Self, &[u8]), Truncated> {
        let (&[content_type, major_version, minor_version, hi, lo], rest) = data
            .split_first_chunk::<RECORD_HEADER_LEN>()
            .ok_or(Truncated)?;
        let length = usize::from(u16::from_be_bytes([hi, lo]));
        Ok((
            Self {
                content_type,
                major_version,
                minor_version,
                length,
            },
            rest,
        ))
    }

    pub const fn version(&self) -> u16 {
        u16::from_be_bytes([self.major_version, self.minor_version])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeHeader {
    pub handshake_type: u8,
    pub body_len: usize,
}

impl HandshakeHeader {
    pub fn parse(data: &[u8]) -> Result<(Self, &[u8]), Truncated> {
        let (&[handshake_type, a, b, c], rest) = data
            .split_first_chunk::<HANDSHAKE_HEADER_LEN>()
            .ok_or(Truncated)?;
        let body_len = (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c);
        Ok((
            Self {
                handshake_type,
                body_len,
            },
            rest,
        ))
    }

    pub const fn total_len(&self) -> usize {
        HANDSHAKE_HEADER_LEN + self.body_len
    }
}

fn decode_ext_header([k0, k1, l0, l1]: [u8; 4]) -> (u16, usize) {
    (
        u16::from_be_bytes([k0, k1]),
        usize::from(u16::from_be_bytes([l0, l1])),
    )
}

fn decode_sni_header([kind, l0, l1]: [u8; 3]) -> (u8, usize) {
    (kind, usize::from(u16::from_be_bytes([l0, l1])))
}

enum ShortHeader {
    Empty,
    NotClientHello,
    IncompleteHeader,
}

fn client_hello_header(data: &[u8]) -> Result<(HandshakeHeader, &[u8]), ShortHeader> {
    let Some(&first) = data.first() else {
        return Err(ShortHeader::Empty);
    };
    if first != HANDSHAKE_TYPE_CLIENT_HELLO {
        return Err(ShortHeader::NotClientHello);
    }
    HandshakeHeader::parse(data).map_err(|Truncated| ShortHeader::IncompleteHeader)
}

trait HelloReader<'a> {
    type Error;

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], Self::Error>;
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Self::Error>;
    fn u8(&mut self) -> Result<u8, Self::Error> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16, Self::Error> {
        Ok(u16::from_be_bytes(*self.array::<2>()?))
    }
    fn check_session_id_len(&self, _len: usize) -> Result<(), Self::Error> {
        Ok(())
    }
    fn check_cipher_suites_len(&self, _len: usize) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct CompleteReader<'a>(&'a [u8]);

impl<'a> CompleteReader<'a> {
    fn vec16(&mut self) -> Result<&'a [u8], Truncated> {
        let len = usize::from(self.u16()?);
        self.bytes(len)
    }

    fn next_item<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Truncated>,
    ) -> Option<Result<T, Truncated>> {
        if self.0.is_empty() {
            return None;
        }
        match read(self) {
            Ok(item) => Some(Ok(item)),
            Err(Truncated) => {
                self.0 = &[];
                Some(Err(Truncated))
            }
        }
    }
}

impl<'a> HelloReader<'a> for CompleteReader<'a> {
    type Error = Truncated;

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], Truncated> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(Truncated)?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Truncated> {
        let (head, tail) = self.0.split_first_chunk::<N>().ok_or(Truncated)?;
        self.0 = tail;
        Ok(head)
    }
}

struct SniffReader<'a> {
    data: &'a [u8],
    limit: usize,
    offset: usize,
}

impl<'a> SniffReader<'a> {
    fn for_handshake(data: &'a [u8], limit: usize) -> Self {
        Self {
            data: data.get(..limit).unwrap_or(data),
            limit,
            offset: HANDSHAKE_HEADER_LEN,
        }
    }

    fn ensure(&self, end: usize) -> Result<(), SniffClientHelloError> {
        if end > self.limit {
            Err(SniffClientHelloError::NotClientHello)
        } else if end > self.data.len() {
            Err(SniffClientHelloError::NeedAtLeast(end))
        } else {
            Ok(())
        }
    }

    fn end_within(&self, len: usize, cap: usize) -> Result<usize, SniffClientHelloError> {
        self.offset
            .checked_add(len)
            .filter(|&end| end <= cap)
            .ok_or(SniffClientHelloError::NotClientHello)
    }
    fn reserve(&self, len: usize) -> Result<usize, SniffClientHelloError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(SniffClientHelloError::NotClientHello)?;
        self.ensure(end)?;
        Ok(end)
    }
}

impl<'a> HelloReader<'a> for SniffReader<'a> {
    type Error = SniffClientHelloError;

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], SniffClientHelloError> {
        let end = self.reserve(len)?;
        let out = self
            .data
            .get(self.offset..end)
            .ok_or(SniffClientHelloError::NotClientHello)?;
        self.offset = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], SniffClientHelloError> {
        let end = self.reserve(N)?;
        let (head, _) = self
            .data
            .get(self.offset..)
            .and_then(<[u8]>::split_first_chunk::<N>)
            .ok_or(SniffClientHelloError::NotClientHello)?;
        self.offset = end;
        Ok(head)
    }

    fn check_session_id_len(&self, len: usize) -> Result<(), SniffClientHelloError> {
        if len > MAX_SESSION_ID_LEN {
            Err(SniffClientHelloError::NotClientHello)
        } else {
            Ok(())
        }
    }

    fn check_cipher_suites_len(&self, len: usize) -> Result<(), SniffClientHelloError> {
        if !len.is_multiple_of(2) {
            Err(SniffClientHelloError::NotClientHello)
        } else {
            Ok(())
        }
    }
}

pub fn split_vec16(data: &[u8]) -> Result<(&[u8], &[u8]), Truncated> {
    let mut r = CompleteReader(data);
    let list = r.vec16()?;
    Ok((list, r.0))
}

fn exact_vec16(data: &[u8]) -> Result<&[u8], ClientHelloError> {
    let (list, tail) = split_vec16(data).map_err(|_| ClientHelloError::Truncated)?;
    if tail.is_empty() {
        Ok(list)
    } else {
        Err(ClientHelloError::TrailingBytes)
    }
}

/// Zero-allocation iterator over `(u16, vec16)` pairs (TLS extensions and ClientHello key shares).
#[derive(Clone, Copy, Debug)]
pub struct Extensions<'a>(CompleteReader<'a>);

impl<'a> Extensions<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self(CompleteReader(data))
    }

    pub const fn is_empty(&self) -> bool {
        self.0.0.is_empty()
    }

    pub const fn remaining_len(&self) -> usize {
        self.0.0.len()
    }
}

impl<'a> Iterator for Extensions<'a> {
    type Item = Result<(u16, &'a [u8]), Truncated>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next_item(|r| {
            let (kind, len) = decode_ext_header(*r.array::<4>()?);
            Ok((kind, r.bytes(len)?))
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ServerNameEntries<'a>(CompleteReader<'a>);

impl<'a> ServerNameEntries<'a> {
    pub fn parse_exact(data: &'a [u8]) -> Result<Self, ClientHelloError> {
        Ok(Self(CompleteReader(exact_vec16(data)?)))
    }

    pub fn parse_prefix(data: &'a [u8]) -> Result<Self, Truncated> {
        Ok(Self(CompleteReader(split_vec16(data)?.0)))
    }

    pub const fn is_empty(&self) -> bool {
        self.0.0.is_empty()
    }

    pub const fn remaining_len(&self) -> usize {
        self.0.0.len()
    }
}

impl<'a> Iterator for ServerNameEntries<'a> {
    type Item = Result<(u8, &'a [u8]), Truncated>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next_item(|r| {
            let (kind, len) = decode_sni_header(*r.array::<3>()?);
            Ok((kind, r.bytes(len)?))
        })
    }
}

pub fn parse_key_share_entries(data: &[u8]) -> Result<Extensions<'_>, ClientHelloError> {
    Ok(Extensions::new(exact_vec16(data)?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHelloView<'a> {
    pub random: &'a [u8; RANDOM_LEN],
    pub session_id: &'a [u8],
    pub cipher_suites: &'a [u8],
    pub compression_methods: &'a [u8],
    extensions: &'a [u8],
}

fn parse_header<'a, R: HelloReader<'a>>(r: &mut R) -> Result<ClientHelloView<'a>, R::Error> {
    let &[_, _, ref random @ .., session_len] = r.array::<{ 2 + RANDOM_LEN + 1 }>()?;
    let session_len = usize::from(session_len);
    r.check_session_id_len(session_len)?;
    let session_id = r.bytes(session_len)?;
    let suites_len = usize::from(r.u16()?);
    r.check_cipher_suites_len(suites_len)?;
    let cipher_suites = r.bytes(suites_len)?;
    let comp_len = usize::from(r.u8()?);
    let compression_methods = r.bytes(comp_len)?;
    Ok(ClientHelloView {
        random,
        session_id,
        cipher_suites,
        compression_methods,
        extensions: &[],
    })
}

impl<'a> ClientHelloView<'a> {
    fn parse_body_raw(body: &'a [u8]) -> Result<(Self, &'a [u8]), ClientHelloError> {
        let mut r = CompleteReader(body);
        let mut view = parse_header(&mut r).map_err(|Truncated| ClientHelloError::Truncated)?;
        if !r.0.is_empty() {
            view.extensions = r.vec16().map_err(|Truncated| ClientHelloError::Truncated)?;
        }
        Ok((view, r.0))
    }

    fn split_handshake(message: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), ClientHelloError> {
        let (hdr, rest) = client_hello_header(message).map_err(|err| match err {
            ShortHeader::NotClientHello => ClientHelloError::NotClientHello,
            ShortHeader::Empty | ShortHeader::IncompleteHeader => ClientHelloError::Truncated,
        })?;
        rest.split_at_checked(hdr.body_len)
            .ok_or(ClientHelloError::Truncated)
    }

    pub fn parse_body_exact(body: &'a [u8]) -> Result<Self, ClientHelloError> {
        let (view, trailing) = Self::parse_body_raw(body)?;
        if trailing.is_empty() {
            Ok(view)
        } else {
            Err(ClientHelloError::TrailingBytes)
        }
    }

    pub fn parse_handshake_exact(message: &'a [u8]) -> Result<Self, ClientHelloError> {
        let (body, trailing) = Self::split_handshake(message)?;
        if !trailing.is_empty() {
            return Err(ClientHelloError::TrailingBytes);
        }
        Self::parse_body_exact(body)
    }

    pub fn parse_handshake_prefix(message: &'a [u8]) -> Result<Self, ClientHelloError> {
        let (body, _) = Self::split_handshake(message)?;
        Ok(Self::parse_body_raw(body)?.0)
    }

    pub const fn extensions(&self) -> Extensions<'a> {
        Extensions::new(self.extensions)
    }
}

/// Extracts the raw SNI `host_name` bytes as soon as its field is complete in a
/// streaming `ClientHello` handshake prefix starting with `[1, u24, ...]`.
pub fn sniff_client_hello_sni(data: &[u8]) -> Result<&[u8], SniffClientHelloError> {
    let (hdr, _) = client_hello_header(data).map_err(|err| match err {
        ShortHeader::Empty => SniffClientHelloError::NeedAtLeast(1),
        ShortHeader::NotClientHello => SniffClientHelloError::NotClientHello,
        ShortHeader::IncompleteHeader => SniffClientHelloError::NeedAtLeast(HANDSHAKE_HEADER_LEN),
    })?;
    let limit = hdr.total_len();
    let mut r = SniffReader::for_handshake(data, limit);
    let _ = parse_header(&mut r)?;
    if r.offset == limit {
        return Err(SniffClientHelloError::NotClientHello);
    }
    let exts_len = usize::from(r.u16()?);
    let exts_end = r.end_within(exts_len, limit)?;
    if exts_end != limit {
        return Err(SniffClientHelloError::NotClientHello);
    }
    while r.offset < exts_end {
        let (kind, len) = decode_ext_header(*r.array::<4>()?);
        let ext_end = r.end_within(len, exts_end)?;
        if kind == EXT_SERVER_NAME {
            if len < 2 {
                return Err(SniffClientHelloError::NotClientHello);
            }
            let names_len = usize::from(r.u16()?);
            let names_end = r.end_within(names_len, ext_end)?;
            if names_end != ext_end {
                return Err(SniffClientHelloError::NotClientHello);
            }
            while r.offset < names_end {
                let (name_type, name_len) = decode_sni_header(*r.array::<3>()?);
                let _ = r.end_within(name_len, names_end)?;
                let name = r.bytes(name_len)?;
                if name_type == SNI_HOST_NAME {
                    return if name.ends_with(b".") {
                        Err(SniffClientHelloError::NotClientHello)
                    } else {
                        Ok(name)
                    };
                }
            }
        } else {
            if ext_end == exts_end {
                return Err(SniffClientHelloError::NoServerName);
            }
            r.ensure(ext_end)?;
            r.offset = ext_end;
        }
    }
    Err(SniffClientHelloError::NoServerName)
}

#[cfg(test)]
#[path = "tls_wire_tests.rs"]
mod tests;
