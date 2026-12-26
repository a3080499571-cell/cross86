//! Print what the x86_64 Mach-O parser sees in a file: `cargo run --example inspect -- FILE`.

use std::env;
use std::fs;

fn main() {
    let path = match env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: inspect FILE");
            std::process::exit(2);
        }
    };
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read {path}: {e}");
            std::process::exit(1);
        }
    };
    match frontend_macho::parse(&bytes) {
        Ok(img) => {
            println!("filetype   = {:#x}", img.filetype);
            println!("cpu_type   = {:#x}", img.cpu_type);
            println!("entry      = {:x?}", img.entry_point);
            println!("chained    = {}", img.has_chained_fixups);
            println!("dyld_info  = {}", img.has_dyld_info);
            println!("segments   = {}", img.segments.len());
            for s in &img.segments {
                println!(
                    "  vm={:#x}+{:#x} file={:#x}+{:#x} prot={:#x}",
                    s.vmaddr, s.vmsize, s.fileoff, s.filesize, s.initprot
                );
            }
            println!("dylibs     = {}", img.dylibs.len());
            for d in &img.dylibs {
                println!("  [{}] {}", d.ordinal, d.name);
            }
            if let Some(id) = &img.id_dylib {
                println!("id_dylib   = {id}");
            }
        }
        Err(e) => {
            eprintln!("parse error: {e}");
            std::process::exit(1);
        }
    }
}
