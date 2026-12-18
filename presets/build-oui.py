#!/usr/bin/env python3
"""Builds presets/oui.bin, the MAC vendor table (REQ: OBS-025, NFR-001, ADR-117, ADR-289).

Source: IEEE Registration Authority's public exports of the MAC address block registries,
  MA-L (24-bit prefixes): https://standards-oui.ieee.org/oui/oui.csv
  MA-M (28-bit prefixes): https://standards-oui.ieee.org/oui28/mam.csv
The registry is public data published by the IEEE. Clean room (NFR-006): nothing here comes
from another project's vendor file (Wireshark's `manuf`, nmap's MAC prefix list, ...).
Downloaded for the committed table on 2026-10-09.

Usage:
  python3 -I presets/build-oui.py oui.csv mam.csv -o presets/oui.bin [--block 128] [--name-block 64]
  python3 -I presets/build-oui.py --dump [presets/oui.bin]     # the canonical dump, on stdout

Reproducible: the same CSVs give the same bytes (sorted, no timestamps). The builder decodes
what it wrote and checks that it reads back to its input before it saves the file.

Format TTOUI2 (all integers little-endian; the reader in crates/telltale/src/identify/oui.rs
checks the sizes and answers "no vendor" for anything it does not understand):
  header (36 bytes)
    0   b"TTOUI2\\0\\0"
    8   u32 vendors            12  u32 MA-M entries        16  u32 MA-L entries
    20  u8  entry_block_log2   21  u8  name_block_log2     22  u16 0
    24  u32 names_len          28  u32 mam_stream_len      32  u32 mal_stream_len
  1. name anchors: ceil(vendors / 2^name_block_log2) u32, the offset of each name block in (2)
  2. names, front-coded in blocks (sorted, deduplicated; vendor index = position): per name
     u8 shared (bytes shared with the previous name, 0 at the first name of a block), the
     remaining UTF-8 bytes, then 0x00. A cut may fall inside a multibyte character; only the
     joined name is UTF-8.
  3. MA-M block keys: ceil(n / 2^entry_block_log2) u32, the prefix (28 bits) of each block's first entry
  4. MA-M block stream offsets: the same count of u32, the offset of each block in (5)
  5. MA-M delta stream: per block, count-1 LEB128 deltas (prefix minus the previous prefix, >= 1)
  6. MA-M vendors: one u16 vendor index per entry
  7-10. the same four sections for MA-L (24-bit prefixes)
"""

import argparse
import csv
import hashlib
import os
import re
import struct
import sys

MAGIC = b"TTOUI2\0\0"
HEADER = 36
MAX_NAME = 32
MAX_VENDORS = 0xFFFF
MAM_BITS = 28
MAL_BITS = 24
DEFAULT_ENTRY_BLOCK = 128
DEFAULT_NAME_BLOCK = 64
MAX_BLOCK = 1 << 16
HERE = os.path.dirname(os.path.abspath(__file__))
# Company-form words dropped from the end of a name ("Apple, Inc." -> "Apple").
SUFFIXES = re.compile(
    r"(,|\s)+(inc|incorporated|ltd|limited|llc|l\.l\.c|corp|corporation|co|company|gmbh|ag|sa|s\.a|"
    r"srl|s\.r\.l|spa|s\.p\.a|bv|b\.v|nv|n\.v|oy|ab|as|a/s|kg|plc|pty|pte|sas|sarl|kk|k\.k|"
    r"co\.,? ?ltd|technology|technologies|tech|electronics|international|holdings|group)\.?$",
    re.IGNORECASE,
)


class BuildError(Exception):
    pass


def short(name: str) -> str:
    """A vendor's display name: whitespace collapsed, company forms dropped, capped."""
    n = " ".join(name.replace("\u00a0", " ").split()).strip(" ,.")
    prev = None
    while prev != n:
        prev = n
        n = SUFFIXES.sub("", n).strip(" ,.")
    if not n:
        n = " ".join(name.split()).strip(" ,.") or "?"
    b = n.encode("utf-8")
    if len(b) > MAX_NAME:
        b = b[:MAX_NAME]
        # Don't cut inside a UTF-8 sequence.
        while b and (b[-1] & 0xC0) == 0x80:
            b = b[:-1]
        if b and b[-1] >= 0xC0:
            b = b[:-1]
        n = b.decode("utf-8").rstrip(" ,.-&")
    return n


def read(path: str, registry: str, digits: int):
    out = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("Registry") != registry:
                continue
            a = row["Assignment"].strip().upper()
            if len(a) != digits or any(c not in "0123456789ABCDEF" for c in a):
                continue
            out[int(a, 16)] = short(row["Organization Name"])
    return out


def leb128(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def log2_of(size: int, what: str) -> int:
    if size < 1 or size > MAX_BLOCK or size & (size - 1):
        raise BuildError(f"{what} must be a power of two between 1 and {MAX_BLOCK}, not {size}")
    return size.bit_length() - 1


def check_name(name: str) -> bytes:
    b = name.encode("utf-8")
    if not b:
        raise BuildError("an empty vendor name")
    if b"\0" in b:
        raise BuildError(f"a NUL in the vendor name {name!r}")
    if len(b) > MAX_NAME:
        raise BuildError(f"the vendor name {name!r} is {len(b)} bytes (the limit is {MAX_NAME})")
    return b


def entries_section(table: dict, bits: int, block: int):
    """The four per-registry sections for a {prefix: vendor index} table: keys, stream offsets,
    delta stream, vendors."""
    keys = sorted(table)
    for k in keys:
        if k < 0 or k >> bits:
            raise BuildError(f"the prefix {k:#x} does not fit in {bits} bits")
    block_keys = bytearray()
    block_offs = bytearray()
    stream = bytearray()
    vendors = bytearray()
    for i, k in enumerate(keys):
        vendors += struct.pack("<H", table[k])
        if i % block == 0:
            block_keys += struct.pack("<I", k)
            block_offs += struct.pack("<I", len(stream))
        else:
            delta = k - keys[i - 1]
            if delta < 1:
                raise BuildError(f"a prefix delta below 1 at {k:#x}")
            stream += leb128(delta)
    return bytes(block_keys), bytes(block_offs), bytes(stream), bytes(vendors)


def build(ma_l: dict, ma_m: dict, entry_block: int = DEFAULT_ENTRY_BLOCK,
          name_block: int = DEFAULT_NAME_BLOCK) -> bytes:
    """The TTOUI2 table for {prefix: name} dicts. Decodes its own output and checks it."""
    elog = log2_of(entry_block, "the entry block size")
    nlog = log2_of(name_block, "the name block size")
    vendors = sorted(set(ma_l.values()) | set(ma_m.values()))
    if len(vendors) > MAX_VENDORS:
        raise BuildError("too many vendors for a u16 index")
    index = {v: i for i, v in enumerate(vendors)}
    raw = [check_name(v) for v in vendors]
    anchors = bytearray()
    names = bytearray()
    for i, b in enumerate(raw):
        shared = 0
        if i % name_block == 0:
            anchors += struct.pack("<I", len(names))
        else:
            prev = raw[i - 1]
            while shared < min(len(prev), len(b)) and prev[shared] == b[shared]:
                shared += 1
        names += bytes([shared]) + b[shared:] + b"\0"
    mam = entries_section({p: index[n] for p, n in ma_m.items()}, MAM_BITS, entry_block)
    mal = entries_section({p: index[n] for p, n in ma_l.items()}, MAL_BITS, entry_block)
    blob = bytearray(MAGIC)
    blob += struct.pack("<III", len(vendors), len(ma_m), len(ma_l))
    blob += struct.pack("<BBHIII", elog, nlog, 0, len(names), len(mam[2]), len(mal[2]))
    assert len(blob) == HEADER
    blob += anchors + names
    for keys, offs, stream, vend in (mam, mal):
        blob += keys + offs + stream + vend
    blob = bytes(blob)
    got_m, got_l = decode(blob)
    if got_m != sorted(ma_m.items()) or got_l != sorted(ma_l.items()):
        raise BuildError("the table does not decode back to its input")
    return blob


def read_varint(blob: bytes, p: int):
    v = 0
    for shift in range(0, 35, 7):
        b = blob[p]
        p += 1
        v |= (b & 0x7F) << shift
        if not b & 0x80:
            return v, p
    raise BuildError("a delta longer than 5 bytes")


def decode(blob: bytes):
    """([(prefix, name)] for MA-M, the same for MA-L), in prefix order. Strict: any
    inconsistency is a BuildError."""
    try:
        return decode_strict(blob)
    except (IndexError, ValueError, struct.error) as e:
        raise BuildError(f"the table is cut short or inconsistent ({e})") from e


def decode_strict(blob: bytes):
    if blob[:8] != MAGIC:
        raise BuildError("not a TTOUI2 table")
    nv, nm, nl, elog, nlog, zero, names_len, mam_len, mal_len = struct.unpack_from("<IIIBBHIII", blob, 8)
    if zero:
        raise BuildError("reserved header bytes are not 0")
    eb, nb = 1 << elog, 1 << nlog
    p = HEADER
    anchors = [struct.unpack_from("<I", blob, p + 4 * i)[0] for i in range(-(-nv // nb))]
    p += 4 * len(anchors)
    names_at, p = p, p + names_len
    # Names: sequential decode, block by block.
    vendors = []
    for blk, start in enumerate(anchors):
        if blk == 0 and start != 0:
            raise BuildError("the first name anchor is not 0")
        q = names_at + start
        prev = b""
        for _ in range(min(nb, nv - blk * nb)):
            shared = blob[q]
            if shared > len(prev) or shared > MAX_NAME:
                raise BuildError("bad shared length")
            end = blob.index(b"\0", q + 1)
            cur = prev[:shared] + blob[q + 1:end]
            if not cur or len(cur) > MAX_NAME:
                raise BuildError("bad name length")
            vendors.append(cur.decode("utf-8"))
            prev, q = cur, end + 1
        if blk + 1 < len(anchors) and q - names_at != anchors[blk + 1]:
            raise BuildError("name block does not end at the next anchor")
        if blk + 1 == len(anchors) and q - names_at != names_len:
            raise BuildError("names do not end at names_len")
    out = []
    for n, bits, stream_len in ((nm, MAM_BITS, mam_len), (nl, MAL_BITS, mal_len)):
        nblocks = -(-n // eb)
        keys = [struct.unpack_from("<I", blob, p + 4 * i)[0] for i in range(nblocks)]
        p += 4 * nblocks
        offs = [struct.unpack_from("<I", blob, p + 4 * i)[0] for i in range(nblocks)]
        p += 4 * nblocks
        stream_at, p = p, p + stream_len
        vend_at, p = p, p + 2 * n
        rows = []
        for b in range(nblocks):
            q = stream_at + offs[b]
            cur = keys[b]
            count = min(eb, n - b * eb)
            for i in range(count):
                if i:
                    d, q = read_varint(blob, q)
                    if d < 1:
                        raise BuildError("a delta below 1")
                    cur += d
                if cur >> bits:
                    raise BuildError("a prefix beyond its width")
                v = struct.unpack_from("<H", blob, vend_at + 2 * (b * eb + i))[0]
                if v >= nv:
                    raise BuildError("a vendor index out of range")
                rows.append((cur, vendors[v]))
            end = offs[b + 1] if b + 1 < nblocks else stream_len
            if q - stream_at != end:
                raise BuildError("a delta stream does not end at its block's end")
        if any(a[0] >= b[0] for a, b in zip(rows, rows[1:])):
            raise BuildError("prefixes are not strictly increasing")
        out.append(rows)
    if p != len(blob):
        raise BuildError("the sections do not add up to the table's size")
    return out[0], out[1]


def dump(blob: bytes) -> bytes:
    """The canonical dump: MA-M entries in prefix order, then MA-L entries, one line each
    (`M %07X name`, `L %06X name`). Its sha256 is recorded in spec/11-decisions.md (ADR-289)
    and its blake3 in presets/testdata/oui-golden.digest."""
    mam, mal = decode(blob)
    lines = [f"M {k:07X} {n}\n" for k, n in mam] + [f"L {k:06X} {n}\n" for k, n in mal]
    return "".join(lines).encode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Builds the embedded MAC vendor table.")
    ap.add_argument("ma_l", nargs="?", help="the IEEE MA-L CSV (oui.csv)")
    ap.add_argument("ma_m", nargs="?", help="the IEEE MA-M CSV (mam.csv)")
    ap.add_argument("-o", "--out", help="where to write the table")
    ap.add_argument("--block", type=int, default=DEFAULT_ENTRY_BLOCK,
                    help="entries per block, a power of two (default %(default)s)")
    ap.add_argument("--name-block", type=int, default=DEFAULT_NAME_BLOCK,
                    help="names per block, a power of two (default %(default)s)")
    ap.add_argument("--dump", nargs="?", const=os.path.join(HERE, "oui.bin"), metavar="TABLE",
                    help="print the canonical dump of a table (default: presets/oui.bin)")
    a = ap.parse_args()
    try:
        if a.dump:
            with open(a.dump, "rb") as f:
                sys.stdout.buffer.write(dump(f.read()))
            return 0
        if not (a.ma_l and a.ma_m and a.out):
            ap.error("oui.csv, mam.csv and -o are required (or use --dump)")
        ma_l = read(a.ma_l, "MA-L", 6)
        ma_m = read(a.ma_m, "MA-M", 7)
        blob = build(ma_l, ma_m, a.block, a.name_block)
    except BuildError as e:
        print(f"build-oui: {e}", file=sys.stderr)
        return 1
    with open(a.out, "wb") as f:
        f.write(blob)
    n_vendors = len(set(ma_l.values()) | set(ma_m.values()))
    print(f"{a.out}: {n_vendors} vendors, {len(ma_m)} MA-M and {len(ma_l)} MA-L prefixes, "
          f"{len(blob)} bytes, sha256 of the dump {hashlib.sha256(dump(blob)).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
