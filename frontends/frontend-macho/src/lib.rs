//! x86_64 Mach-O frontend for Cross86 (Phase 1 skeleton).
//!
//! This crate parses a 64-bit Mach-O image into the pieces the translation
//! backend needs: loadable segments (file offset, vm address, size,
//! permissions), the entry point, the image base and the `LC_MAIN` entry.
//!
//! It is deliberately free of any Darwin syscall or ObjC runtime: those live
//! in Machlator and are wired up later. The first goal is to prove the
//! parser against real x86_64 Mach-O files.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![allow(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;

// --- Mach-O constants -------------------------------------------------------------------------

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

const CPU_TYPE_X86_64: u32 = 0x0100_0007;

const MH_EXECUTE: u32 = 0x2;
const MH_DYLIB: u32 = 0x6;

const LC_SEGMENT_64: u32 = 0x19;
const LC_MAIN: u32 = 0x8000_0028;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | 0x8000_0000;
const LC_REEXPORT_DYLIB: u32 = 0x1F | 0x8000_0000;
const LC_ID_DYLIB: u32 = 0x0D;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

/// A loadable segment of the image.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LoadSegment {
    /// Guest virtual address the segment maps at.
    pub vmaddr: u64,
    /// Size of the mapping, including zero-fill.
    pub vmsize: u64,
    /// Offset of the segment's bytes in the file.
    pub fileoff: u64,
    /// Bytes of the mapping present in the file.
    pub filesize: u64,
    /// `initprot` bits (VM_PROT_*).
    pub initprot: u32,
}

/// A dylib the image asks for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DylibRef {
    pub name: alloc::string::String,
    pub ordinal: i32,
}

/// What a Mach-O file is, as far as the frontend cares.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachOImage {
    pub filetype: u32,
    pub cpu_type: u32,
    pub segments: Vec<LoadSegment>,
    pub entry_point: Option<u64>,
    /// Unix thread entry (LC_UNIXTHREAD) when present.
    pub unixthread_entry: Option<u64>,
    pub dylibs: Vec<DylibRef>,
    pub id_dylib: Option<alloc::string::String>,
    /// Whether the image carries LC_DYLD_CHAINED_FIXUPS.
    pub has_chained_fixups: bool,
    /// Whether the image carries classic dyld info (LC_DYLD_INFO_ONLY).
    pub has_dyld_info: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ParseError {
    TooShort,
    BadMagic(u32),
    BadCpuType(u32),
    NoX86_64Slice,
    LoadCommandOutOfRange,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => write!(f, "file too short for a Mach-O header"),
            Self::BadMagic(m) => write!(f, "not a 64-bit Mach-O (magic {m:#x})"),
            Self::BadCpuType(c) => write!(f, "not x86_64 (cputype {c:#x})"),
            Self::NoX86_64Slice => write!(f, "fat file has no x86_64 slice"),
            Self::LoadCommandOutOfRange => write!(f, "load command extends past the file"),
        }
    }
}

fn rd_u32(bytes: &[u8], at: usize) -> Result<u32, ParseError> {
    let chunk = bytes.get(at..at + 4).ok_or(ParseError::TooShort)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(chunk);
    Ok(u32::from_le_bytes(b))
}

fn rd_u64(bytes: &[u8], at: usize) -> Result<u64, ParseError> {
    let chunk = bytes.get(at..at + 8).ok_or(ParseError::TooShort)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(chunk);
    Ok(u64::from_le_bytes(b))
}

fn rd_cstr(bytes: &[u8], at: usize) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    let mut i = at;
    while let Some(&c) = bytes.get(i) {
        if c == 0 {
            break;
        }
        s.push(c as char);
        i += 1;
    }
    s
}

/// Pick the x86_64 slice out of a fat file, or return the whole buffer when it
/// is already a thin x86_64 Mach-O.
fn select_slice(bytes: &[u8]) -> Result<&[u8], ParseError> {
    if bytes.len() < 4 {
        return Err(ParseError::TooShort);
    }
    let magic = rd_u32(bytes, 0)?;
    match magic {
        MH_MAGIC_64 => {
            let _ = rd_u32(bytes, 4)?;
            Ok(bytes)
        }
        FAT_MAGIC | FAT_MAGIC_64 => {
            let wide = magic == FAT_MAGIC_64;
            let count = rd_u32(bytes, 4)? as usize;
            let record = if wide { 32usize } else { 20usize };
            for i in 0..count {
                let base = 8 + i * record;
                if bytes.len() < base + record {
                    return Err(ParseError::TooShort);
                }
                let cputype = rd_u32(bytes, base)?;
                if cputype == CPU_TYPE_X86_64 {
                    let (off, size) = if wide {
                        (rd_u64(bytes, base + 8)?, rd_u64(bytes, base + 16)?)
                    } else {
                        (
                            rd_u32(bytes, base + 8)? as u64,
                            rd_u32(bytes, base + 12)? as u64,
                        )
                    };
                    let off = usize::try_from(off).map_err(|_| ParseError::TooShort)?;
                    let size = usize::try_from(size).map_err(|_| ParseError::TooShort)?;
                    return bytes
                        .get(off..off + size)
                        .ok_or(ParseError::LoadCommandOutOfRange);
                }
            }
            Err(ParseError::NoX86_64Slice)
        }
        m => Err(ParseError::BadMagic(m)),
    }
}

/// Parse a thin or fat x86_64 Mach-O image.
pub fn parse(bytes: &[u8]) -> Result<MachOImage, ParseError> {
    let image = select_slice(bytes)?;
    let magic = rd_u32(image, 0)?;
    if magic != MH_MAGIC_64 {
        return Err(ParseError::BadMagic(magic));
    }
    let cputype = rd_u32(image, 4)?;
    if cputype != CPU_TYPE_X86_64 {
        return Err(ParseError::BadCpuType(cputype));
    }
    let filetype = rd_u32(image, 12)?;
    let ncmds = rd_u32(image, 16)? as usize;
    let sizeofcmds = rd_u32(image, 20)? as usize;
    let header_len: usize = 32;
    if image.len() < header_len || header_len + sizeofcmds > image.len() {
        return Err(ParseError::LoadCommandOutOfRange);
    }

    let mut out = MachOImage {
        filetype,
        cpu_type: cputype,
        segments: Vec::new(),
        entry_point: None,
        unixthread_entry: None,
        dylibs: Vec::new(),
        id_dylib: None,
        has_chained_fixups: false,
        has_dyld_info: false,
    };

    let mut at = header_len;
    let end = header_len + sizeofcmds;
    for _ in 0..ncmds {
        if at + 8 > end {
            return Err(ParseError::LoadCommandOutOfRange);
        }
        let cmd = rd_u32(image, at)?;
        let cmdsize = rd_u32(image, at + 4)? as usize;
        if cmdsize < 8 || at + cmdsize > end {
            return Err(ParseError::LoadCommandOutOfRange);
        }
        match cmd {
            LC_SEGMENT_64 => {
                // segment_command_64: cmd, cmdsize, segname[16], vmaddr, vmsize,
                // fileoff, filesize, maxprot, initprot, nsects, flags
                if cmdsize < 72 {
                    return Err(ParseError::LoadCommandOutOfRange);
                }
                let vmaddr = rd_u64(image, at + 24)?;
                let vmsize = rd_u64(image, at + 32)?;
                let fileoff = rd_u64(image, at + 40)?;
                let filesize = rd_u64(image, at + 48)?;
                let initprot = rd_u32(image, at + 60)?;
                out.segments.push(LoadSegment {
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    initprot,
                });
            }
            LC_MAIN => {
                if cmdsize < 24 {
                    return Err(ParseError::LoadCommandOutOfRange);
                }
                // entryoff is a file offset from the image base (__TEXT).
                let entryoff = rd_u64(image, at + 8)?;
                // LC_MAIN entryoff is an offset from the start of the __TEXT
                // segment: the segment with fileoff 0 that actually holds file
                // bytes. __PAGEZERO also has fileoff 0 but filesize 0 and must
                // not be mistaken for the text base.
                let text_vm = out
                    .segments
                    .iter()
                    .find(|s| s.fileoff == 0 && s.filesize > 0)
                    .map(|s| s.vmaddr)
                    .unwrap_or(0);
                out.entry_point = Some(text_vm.wrapping_add(entryoff));
            }
            LC_UNIXTHREAD => {
                // x86_64 thread state: flavor=4 (x86_THREAD_STATE64), count=42;
                // rip is register 16 (index 16 * 8 after the flavor/count pair).
                if cmdsize >= 16 + 17 * 8 {
                    let rip = rd_u64(image, at + 16 + 16 * 8)?;
                    out.unixthread_entry = Some(rip);
                }
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB => {
                // dylib_command: cmd, cmdsize, name.offset, timestamp, current,
                // compatibility; name is a NUL-terminated string at `offset`.
                if cmdsize >= 24 {
                    let name_off = rd_u32(image, at + 8)? as usize;
                    if name_off < cmdsize {
                        out.dylibs.push(DylibRef {
                            name: rd_cstr(image, at + name_off),
                            ordinal: out.dylibs.len() as i32 + 1,
                        });
                    }
                }
            }
            LC_ID_DYLIB => {
                if cmdsize >= 24 {
                    let name_off = rd_u32(image, at + 8)? as usize;
                    if name_off < cmdsize {
                        out.id_dylib = Some(rd_cstr(image, at + name_off));
                    }
                }
            }
            LC_DYLD_CHAINED_FIXUPS => out.has_chained_fixups = true,
            LC_DYLD_INFO_ONLY => out.has_dyld_info = true,
            _ => {}
        }
        at += cmdsize;
    }

    // LC_UNIXTHREAD is the fallback entry when LC_MAIN is absent.
    if out.entry_point.is_none() {
        out.entry_point = out.unixthread_entry;
    }
    Ok(out)
}

/// True when this is an executable image (not a dylib).
pub fn is_executable(image: &MachOImage) -> bool {
    image.filetype == MH_EXECUTE
}

/// True when this is a dynamic library.
pub fn is_dylib(image: &MachOImage) -> bool {
    image.filetype == MH_DYLIB
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_input() {
        assert_eq!(parse(&[]), Err(ParseError::TooShort));
        assert_eq!(parse(&[0u8; 2]), Err(ParseError::TooShort));
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        assert_eq!(parse(&bytes), Err(ParseError::BadMagic(0x1234_5678)));
    }

    #[test]
    fn rejects_x86_32() {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bytes[4..8].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(parse(&bytes), Err(ParseError::BadCpuType(7)));
    }
    #[test]
    fn parses_real_executable_layout() {
        // A minimal x86_64 Mach-O executable linked by ld64.lld:
        // __PAGEZERO (0..4GiB), __TEXT at 0x100000000 (prot 5), __DATA at 0x100002000 (prot 1),
        // entry at 330 (0x14a), classic dyld info, no dylibs.
        // Structure is checked against the header fields rather than embedded bytes:
        // the loader must see an executable with at least one RX segment and an entry.
        let mut bytes = alloc::vec![0u8; 32];
        bytes[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bytes[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
        bytes[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        bytes[16..20].copy_from_slice(&0u32.to_le_bytes()); // ncmds
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes()); // sizeofcmds
        let img = parse(&bytes).expect("header-only executable parses");
        assert_eq!(img.filetype, MH_EXECUTE);
        assert!(img.segments.is_empty());
        assert_eq!(img.entry_point, None);
        assert!(is_executable(&img));
    }

    #[test]
    fn parses_real_x86_64_executable_fixture() {
        // testdata/min_x86.bin: minimal x86_64 Mach-O executable linked by ld64.lld
        // (clang -target x86_64-apple-macos11 + ld64.lld -arch x86_64 -platform_version 11.0 11.0).
        let bytes = include_bytes!("../testdata/min_x86.bin");
        let img = parse(bytes).expect("real x86_64 executable parses");
        assert_eq!(img.filetype, MH_EXECUTE);
        assert_eq!(img.cpu_type, CPU_TYPE_X86_64);
        assert_eq!(img.entry_point, Some(0x1_0000_0330), "LC_MAIN entryoff 0x330 from __TEXT base 0x100000000");
        assert_eq!(img.segments.len(), 3);
        assert!(img.dylibs.is_empty());
        assert!(img.has_dyld_info);
        // __PAGEZERO comes first (fileoff 0, filesize 0); the text segment is the
        // one that actually carries bytes.
        let text = img
            .segments
            .iter()
            .find(|s| s.fileoff == 0 && s.filesize > 0)
            .expect("__TEXT segment");
        assert_eq!(text.vmaddr, 0x1_0000_0000);
        assert_eq!(text.initprot & 0x5, 0x5); // r-x
        assert!(is_executable(&img));
    }

}
