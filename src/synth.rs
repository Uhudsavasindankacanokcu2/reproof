// Minimal valid ELF64, Mach-O 64, and PE32+ generators for deterministic self-tests.

pub fn build_elf64(relro: bool, extra_sym: Option<&str>, high_entropy_sec: bool) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELF64
    b[5] = 1; // little-endian
    b[6] = 1; // version
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
    b[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    let phoff = 64u64;
    let phnum = if relro { 2u16 } else { 1u16 };
    b[32..40].copy_from_slice(&phoff.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&phnum.to_le_bytes());

    // PT_GNU_STACK (RW, non-exec)
    let mut ph_stack = vec![0u8; 56];
    ph_stack[0..4].copy_from_slice(&0x6474_e551u32.to_le_bytes());
    ph_stack[4..8].copy_from_slice(&6u32.to_le_bytes());
    b.extend_from_slice(&ph_stack);

    if relro {
        let mut ph_relro = vec![0u8; 56];
        ph_relro[0..4].copy_from_slice(&0x6474_e552u32.to_le_bytes());
        ph_relro[4..8].copy_from_slice(&4u32.to_le_bytes());
        b.extend_from_slice(&ph_relro);
    }

    // String tables
    let shstrtab_off = b.len() as u64;
    let mut shstrtab = b"\0.shstrtab\0.dynstr\0.dynsym\0".to_vec();
    if high_entropy_sec {
        shstrtab.extend_from_slice(b".payload\0");
    }
    let shstrtab_sz = shstrtab.len() as u64;
    b.extend_from_slice(&shstrtab);

    let dynstr_off = b.len() as u64;
    let mut dynstr = b"\0__stack_chk_fail\0".to_vec();
    let extra_sym_off = if let Some(sym) = extra_sym {
        let off = dynstr.len() as u32;
        dynstr.extend_from_slice(sym.as_bytes());
        dynstr.push(0);
        Some(off)
    } else {
        None
    };
    let dynstr_sz = dynstr.len() as u64;
    b.extend_from_slice(&dynstr);

    // .dynsym (null + __stack_chk_fail + optional extra import)
    let dynsym_off = b.len() as u64;
    let mut dynsym = vec![0u8; 24]; // STN_UNDEF
    let mut sym1 = vec![0u8; 24];
    sym1[0..4].copy_from_slice(&1u32.to_le_bytes()); // __stack_chk_fail
    dynsym.extend_from_slice(&sym1);
    if let Some(off) = extra_sym_off {
        let mut sym2 = vec![0u8; 24];
        sym2[0..4].copy_from_slice(&off.to_le_bytes());
        dynsym.extend_from_slice(&sym2);
    }
    let dynsym_sz = dynsym.len() as u64;
    b.extend_from_slice(&dynsym);

    // Optional high-entropy section (256 distinct bytes -> entropy 8.00)
    let payload_off = b.len() as u64;
    let payload_sz = if high_entropy_sec {
        let p: Vec<u8> = (0u8..=255).collect();
        b.extend_from_slice(&p);
        b.extend_from_slice(b"https://c2.attacker.tld/beacon\0");
        p.len() as u64
    } else {
        0u64
    };

    let shoff = b.len() as u64;
    let shnum: u16 = if high_entropy_sec { 5 } else { 4 };
    b[40..48].copy_from_slice(&shoff.to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&shnum.to_le_bytes());
    b[62..64].copy_from_slice(&1u16.to_le_bytes()); // shstrndx = 1

    let push_sh =
        |buf: &mut Vec<u8>, name: u32, typ: u32, off: u64, sz: u64, link: u32, entsz: u64| {
            let mut s = vec![0u8; 64];
            s[0..4].copy_from_slice(&name.to_le_bytes());
            s[4..8].copy_from_slice(&typ.to_le_bytes());
            s[24..32].copy_from_slice(&off.to_le_bytes());
            s[32..40].copy_from_slice(&sz.to_le_bytes());
            s[40..44].copy_from_slice(&link.to_le_bytes());
            s[56..64].copy_from_slice(&entsz.to_le_bytes());
            buf.extend_from_slice(&s);
        };

    push_sh(&mut b, 0, 0, 0, 0, 0, 0); // NULL
    push_sh(&mut b, 1, 3, shstrtab_off, shstrtab_sz, 0, 0); // .shstrtab
    push_sh(&mut b, 11, 3, dynstr_off, dynstr_sz, 0, 0); // .dynstr
    push_sh(&mut b, 19, 11, dynsym_off, dynsym_sz, 2, 24); // .dynsym (link=2 -> .dynstr)
    if high_entropy_sec {
        push_sh(&mut b, 27, 1, payload_off, payload_sz, 0, 0); // .payload
    }
    b
}

pub fn build_macho64(signed: bool) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
    b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    let ncmds: u32 = if signed { 2 } else { 1 };
    b[16..20].copy_from_slice(&ncmds.to_le_bytes());
    b[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE

    // LC_LOAD_DYLIB (size 32)
    let mut lc = vec![0u8; 40];
    lc[0..4].copy_from_slice(&0xcu32.to_le_bytes());
    lc[4..8].copy_from_slice(&40u32.to_le_bytes());
    lc[8..12].copy_from_slice(&24u32.to_le_bytes());
    lc[24..39].copy_from_slice(b"/usr/lib/libz.1");
    b.extend_from_slice(&lc);

    if signed {
        let mut cs = vec![0u8; 16];
        cs[0..4].copy_from_slice(&0x1du32.to_le_bytes()); // LC_CODE_SIGNATURE
        cs[4..8].copy_from_slice(&16u32.to_le_bytes());
        cs[8..12].copy_from_slice(&88u32.to_le_bytes());
        cs[12..16].copy_from_slice(&36u32.to_le_bytes());
        b.extend_from_slice(&cs);

        // Minimal SuperBlob with CodeDirectory having CS_RUNTIME (0x10000)
        b.extend_from_slice(&0xfade_0cc0u32.to_be_bytes());
        b.extend_from_slice(&36u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&20u32.to_be_bytes()); // blob offset
        b.extend_from_slice(&0xfade_0c02u32.to_be_bytes()); // CodeDirectory
        b.extend_from_slice(&16u32.to_be_bytes());
        b.extend_from_slice(&0x0002_0400u32.to_be_bytes());
        b.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // CS_RUNTIME
    }
    b
}

pub fn build_pe64(rwx: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x80];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b.extend_from_slice(b"PE\0\0");

    // COFF header (20 bytes)
    let mut coff = vec![0u8; 20];
    coff[0..2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    coff[2..4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    coff[16..18].copy_from_slice(&240u16.to_le_bytes()); // opt header size
    b.extend_from_slice(&coff);

    // Optional header PE32+ (240 bytes)
    let mut opt = vec![0u8; 240];
    opt[0..2].copy_from_slice(&0x20bu16.to_le_bytes());
    let dll_chars: u16 = 0x0020 | 0x0040 | 0x0100 | 0x4000; // HIGH_ENTROPY|DYNAMIC_BASE|NX|CFG
    opt[70..72].copy_from_slice(&dll_chars.to_le_bytes());
    b.extend_from_slice(&opt);

    // Section header (40 bytes)
    let mut sec = vec![0u8; 40];
    sec[0..5].copy_from_slice(b".text");
    sec[8..12].copy_from_slice(&16u32.to_le_bytes());
    sec[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
    sec[16..20].copy_from_slice(&16u32.to_le_bytes());
    let raw_ptr = (b.len() + 40) as u32;
    sec[20..24].copy_from_slice(&raw_ptr.to_le_bytes());
    let chars: u32 = if rwx {
        0x2000_0000 | 0x8000_0000
    } else {
        0x2000_0000
    };
    sec[36..40].copy_from_slice(&chars.to_le_bytes());
    b.extend_from_slice(&sec);
    b.extend_from_slice(&[0x90; 16]);
    b
}
