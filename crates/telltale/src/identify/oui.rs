//! MAC vendors (REQ: OBS-025, NFR-001, ADR-117, ADR-289) from the IEEE registry, compacted by
//! `presets/build-oui.py` into `presets/oui.bin` (format `TTOUI2`, described in that script).
//! Read once, in place: the table is block-indexed (a directory of each block's first prefix, a
//! delta-coded stream of the rest) and the vendor names are front-coded in blocks, so a lookup
//! walks at most one block of each and builds the one name it returns.
//!
//! A table this reader does not understand (another magic, wrong sizes, unordered
//! directories) is a build error that shows up as "no vendor" for every address: the checks
//! never fail loudly and no step of a lookup can panic.

use std::sync::OnceLock;

static BLOB: &[u8] = include_bytes!("../../../../presets/oui.bin");
const MAGIC: &[u8; 8] = b"TTOUI2\0\0";
const HEADER: usize = 36;
/// The longest vendor name the builder writes.
const MAX_NAME: usize = 32;
/// Block sizes above 2^16 entries or names are not a table this reader knows.
const MAX_LOG2: u8 = 16;
const MAM_BITS: u32 = 28;
const MAL_BITS: u32 = 24;

/// One registry (MA-M or MA-L): block directory, delta stream and vendor indexes.
struct Index<'a> {
    n: usize,
    /// First prefix of each block: `u32` each.
    keys: &'a [u8],
    /// Offset of each block in `stream`: `u32` each.
    offs: &'a [u8],
    /// `count - 1` LEB128 deltas per block.
    stream: &'a [u8],
    /// One `u16` vendor index per entry.
    vendors: &'a [u8],
}

struct Table<'a> {
    vendors: usize,
    entry_log2: u8,
    name_log2: u8,
    /// Offset of each name block in `names`: `u32` each.
    anchors: &'a [u8],
    names: &'a [u8],
    mam: Index<'a>,
    mal: Index<'a>,
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    let at = i.checked_mul(4)?;
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    let at = i.checked_mul(2)?;
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn count(blob: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32_at(blob.get(at..)?, 0)?).ok()
}

/// `n` items in blocks of `2^log2`: how many blocks.
fn blocks(n: usize, log2: u8) -> Option<usize> {
    let size = 1usize.checked_shl(u32::from(log2))?;
    n.checked_add(size - 1).map(|v| v / size)
}

/// Takes `len` bytes at `*p` and moves `*p` past them.
fn take<'a>(blob: &'a [u8], p: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = p.checked_add(len)?;
    let s = blob.get(*p..end)?;
    *p = end;
    Some(s)
}

/// Checks a block directory: the keys strictly increase and fit `bits`; the stream offsets
/// start at 0, never decrease and stay inside the stream.
fn index<'a>(
    blob: &'a [u8],
    p: &mut usize,
    n: usize,
    log2: u8,
    stream_len: usize,
    bits: u32,
) -> Option<Index<'a>> {
    let nb = blocks(n, log2)?;
    let dir = nb.checked_mul(4)?;
    let keys = take(blob, p, dir)?;
    let offs = take(blob, p, dir)?;
    let stream = take(blob, p, stream_len)?;
    let vendors = take(blob, p, n.checked_mul(2)?)?;
    let mut prev: Option<u32> = None;
    let mut prev_off = 0u32;
    for i in 0..nb {
        let k = u32_at(keys, i)?;
        if k >> bits != 0 || prev.is_some_and(|q| k <= q) {
            return None;
        }
        prev = Some(k);
        let o = u32_at(offs, i)?;
        if o < prev_off || usize::try_from(o).ok()? > stream_len || (i == 0 && o != 0) {
            return None;
        }
        prev_off = o;
    }
    Some(Index {
        n,
        keys,
        offs,
        stream,
        vendors,
    })
}

fn parse(blob: &[u8]) -> Option<Table<'_>> {
    if blob.get(..8)? != MAGIC {
        return None;
    }
    let vendors = count(blob, 8)?;
    let mid_count = count(blob, 12)?;
    let large_count = count(blob, 16)?;
    let (entry_log2, name_log2) = (*blob.get(20)?, *blob.get(21)?);
    if entry_log2 > MAX_LOG2 || name_log2 > MAX_LOG2 || u16_at(blob.get(22..)?, 0)? != 0 {
        return None;
    }
    let names_len = count(blob, 24)?;
    let mid_stream = count(blob, 28)?;
    let large_stream = count(blob, 32)?;
    let mut p = HEADER;
    let anchors = take(blob, &mut p, blocks(vendors, name_log2)?.checked_mul(4)?)?;
    let names = take(blob, &mut p, names_len)?;
    let mam = index(blob, &mut p, mid_count, entry_log2, mid_stream, MAM_BITS)?;
    let mal = index(
        blob,
        &mut p,
        large_count,
        entry_log2,
        large_stream,
        MAL_BITS,
    )?;
    if p != blob.len() {
        return None;
    }
    // The first anchor is 0, later ones strictly increase inside the names.
    let mut prev: Option<usize> = None;
    for i in 0..anchors.len() / 4 {
        let a = usize::try_from(u32_at(anchors, i)?).ok()?;
        if a >= names.len() || prev.map_or(a != 0, |q| a <= q) {
            return None;
        }
        prev = Some(a);
    }
    Some(Table {
        vendors,
        entry_log2,
        name_log2,
        anchors,
        names,
        mam,
        mal,
    })
}

/// One LEB128 `u32` from `s` at `*p`, never reading at or past `end`. At most five bytes.
fn varint(s: &[u8], p: &mut usize, end: usize) -> Option<u32> {
    let mut v = 0u64;
    for shift in (0..35).step_by(7) {
        if *p >= end {
            return None;
        }
        let b = *s.get(*p)?;
        *p = p.checked_add(1)?;
        v |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return u32::try_from(v).ok().filter(|d| *d != 0);
        }
    }
    None
}

impl Index<'_> {
    /// The vendor index registered for `want`, or `None`. Any inconsistency in the walk is
    /// "not found".
    fn find(&self, want: u32, log2: u8) -> Option<u16> {
        let nb = self.keys.len() / 4;
        // The last block whose first prefix is <= want.
        let (mut lo, mut hi) = (0usize, nb);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if u32_at(self.keys, mid)? <= want {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let b = lo.checked_sub(1)?;
        let size = 1usize.checked_shl(u32::from(log2))?;
        let first = b.checked_mul(size)?;
        let in_block = self.n.checked_sub(first)?.min(size);
        let mut cur = u32_at(self.keys, b)?;
        if cur == want {
            return u16_at(self.vendors, first);
        }
        let mut pos = usize::try_from(u32_at(self.offs, b)?).ok()?;
        let end = match b.checked_add(1).filter(|n| *n < nb) {
            Some(next) => usize::try_from(u32_at(self.offs, next)?).ok()?,
            None => self.stream.len(),
        };
        for i in 1..in_block {
            cur = cur.checked_add(varint(self.stream, &mut pos, end)?)?;
            if cur > want {
                return None;
            }
            if cur == want {
                // The last entry of a block must also end the block's stream.
                if i + 1 == in_block && pos != end {
                    return None;
                }
                return u16_at(self.vendors, first.checked_add(i)?);
            }
        }
        // A miss, or a hit on a block's last entry whose delta stream does not end at the block's end: no vendor.
        None
    }
}

impl Table<'_> {
    /// Vendor name number `idx`, decoded from its name block.
    fn name(&self, idx: u16) -> Option<String> {
        let idx = usize::from(idx);
        if idx >= self.vendors {
            return None;
        }
        let mask = 1usize
            .checked_shl(u32::from(self.name_log2))?
            .checked_sub(1)?;
        let at = usize::try_from(u32_at(self.anchors, idx >> self.name_log2)?).ok()?;
        let mut rest = self.names.get(at..)?.iter();
        let mut buf = [0u8; MAX_NAME];
        let mut len = 0usize;
        for _ in 0..=(idx & mask) {
            let shared = usize::from(*rest.next()?);
            if shared > len {
                return None;
            }
            len = shared;
            loop {
                let c = *rest.next()?;
                if c == 0 {
                    break;
                }
                *buf.get_mut(len)? = c;
                len += 1;
            }
        }
        if len == 0 {
            return None;
        }
        String::from_utf8(buf.get(..len)?.to_vec()).ok()
    }

    /// The 28-bit (MA-M) block first, then the 24-bit (MA-L) one. A vendor index past the
    /// table's vendors is "no vendor" (no fall-through to MA-L).
    fn lookup(&self, mac: [u8; 6]) -> Option<String> {
        if mac[0] & 0x02 != 0 {
            return None;
        }
        let v28 = (u32::from(mac[0]) << 20)
            | (u32::from(mac[1]) << 12)
            | (u32::from(mac[2]) << 4)
            | (u32::from(mac[3]) >> 4);
        let v24 = (u32::from(mac[0]) << 16) | (u32::from(mac[1]) << 8) | u32::from(mac[2]);
        let idx = self
            .mam
            .find(v28, self.entry_log2)
            .or_else(|| self.mal.find(v24, self.entry_log2))?;
        self.name(idx)
    }
}

fn table() -> Option<&'static Table<'static>> {
    static T: OnceLock<Option<Table<'static>>> = OnceLock::new();
    T.get_or_init(|| parse(BLOB)).as_ref()
}

/// The vendor registered for `mac`'s prefix: the 28-bit (MA-M) block first, then the 24-bit
/// (MA-L) one. `None` for a locally administered address (a phone's private Wi-Fi address,
/// a VM) or an unregistered prefix.
pub(crate) fn lookup(mac: [u8; 6]) -> Option<String> {
    table()?.lookup(mac)
}

/// A MAC's registry prefix as shown in evidence (`D0:4D:2C`).
pub(crate) fn prefix_text(mac: [u8; 6]) -> String {
    format!("{:02X}:{:02X}:{:02X}", mac[0], mac[1], mac[2])
}

/// `aa:bb:cc:dd:ee:ff` (or `-` separated) → bytes.
pub(crate) fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.trim().split([':', '-']);
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// (vendors, MA-M prefixes, MA-L prefixes, bytes) of the embedded table.
pub(crate) fn stats() -> (usize, usize, usize, usize) {
    table().map_or((0, 0, 0, BLOB.len()), |t| {
        (t.vendors, t.mam.n, t.mal.n, BLOB.len())
    })
}

#[cfg(test)]
mod tests;
