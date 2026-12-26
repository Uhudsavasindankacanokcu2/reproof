// Minimal valid ELF64, Mach-O 64, Universal Fat, and PE32+ generators for deterministic self-tests.

pub fn build_elf64_full(
    relro: bool,
    extra_sym: Option<&str>,
    high_entropy_sec: bool,
    add_ifunc: bool,
    cet_enabled: bool,
) -> Vec<u8> {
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

    let shstrtab_off = b.len() as u64;
    let mut shstrtab = b"\0.shstrtab\0.dynstr\0.dynsym\0.note.gnu.property\0".to_vec();
    let payload_name_off = shstrtab.len() as u32;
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
    let ifunc_sym_off = if add_ifunc {
        let off = dynstr.len() as u32;
        dynstr.extend_from_slice(b"crc32_resolve\0");
        Some(off)
    } else {
        None
    };
    let dynstr_sz = dynstr.len() as u64;
    b.extend_from_slice(&dynstr);

    let dynsym_off = b.len() as u64;
    let mut dynsym = vec![0u8; 24];
    let mut sym1 = vec![0u8; 24];
    sym1[0..4].copy_from_slice(&1u32.to_le_bytes());
    dynsym.extend_from_slice(&sym1);
    if let Some(off) = extra_sym_off {
        let mut sym2 = vec![0u8; 24];
        sym2[0..4].copy_from_slice(&off.to_le_bytes());
        dynsym.extend_from_slice(&sym2);
    }
    if let Some(off) = ifunc_sym_off {
        let mut sym3 = vec![0u8; 24];
        sym3[0..4].copy_from_slice(&off.to_le_bytes());
        sym3[4] = 0x1a; // STB_GLOBAL | STT_GNU_IFUNC (10)
        dynsym.extend_from_slice(&sym3);
    }
    let dynsym_sz = dynsym.len() as u64;
    b.extend_from_slice(&dynsym);

    // .note.gnu.property carrying x86 IBT/SHSTK flag.
    let note_off = b.len() as u64;
    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes()); // namesz
    note.extend_from_slice(&16u32.to_le_bytes()); // descsz
    note.extend_from_slice(&5u32.to_le_bytes()); // NT_GNU_PROPERTY_TYPE_0
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&0xc000_0002u32.to_le_bytes()); // GNU_PROPERTY_X86_FEATURE_1_AND
    note.extend_from_slice(&4u32.to_le_bytes()); // pr_datasz
    let cet_bits: u32 = if cet_enabled { 0x3 } else { 0x0 };
    note.extend_from_slice(&cet_bits.to_le_bytes());
    note.extend_from_slice(&0u32.to_le_bytes()); // 8-byte pad
    let note_sz = note.len() as u64;
    b.extend_from_slice(&note);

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
    let shnum: u16 = if high_entropy_sec { 6 } else { 5 };
    b[40..48].copy_from_slice(&shoff.to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&shnum.to_le_bytes());
    b[62..64].copy_from_slice(&1u16.to_le_bytes());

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

    push_sh(&mut b, 0, 0, 0, 0, 0, 0);
    push_sh(&mut b, 1, 3, shstrtab_off, shstrtab_sz, 0, 0);
    push_sh(&mut b, 11, 3, dynstr_off, dynstr_sz, 0, 0);
    push_sh(&mut b, 19, 11, dynsym_off, dynsym_sz, 2, 24);
    push_sh(&mut b, 27, 7, note_off, note_sz, 0, 0);
    if high_entropy_sec {
        push_sh(&mut b, payload_name_off, 1, payload_off, payload_sz, 0, 0);
    }
    b
}

pub fn build_macho64(signed: bool) -> Vec<u8> {
    build_macho64_identity(signed, "TEAMAAAA11", "com.example.app", None)
}

pub fn build_macho64_identity(
    signed: bool,
    team_id: &str,
    signing_id: &str,
    entitlement: Option<&str>,
) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
    let ncmds: u32 = if signed { 2 } else { 1 };
    b[16..20].copy_from_slice(&ncmds.to_le_bytes());
    b[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE

    let mut lc = vec![0u8; 40];
    lc[0..4].copy_from_slice(&0xcu32.to_le_bytes());
    lc[4..8].copy_from_slice(&40u32.to_le_bytes());
    lc[8..12].copy_from_slice(&24u32.to_le_bytes());
    lc[24..39].copy_from_slice(b"/usr/lib/libz.1");
    b.extend_from_slice(&lc);

    if signed {
        let mut cd = vec![0u8; 52];
        cd[0..4].copy_from_slice(&0xfade_0c02u32.to_be_bytes());
        cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
        cd[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // CS_RUNTIME
        let ident_off = 52u32;
        cd[20..24].copy_from_slice(&ident_off.to_be_bytes());
        cd.extend_from_slice(signing_id.as_bytes());
        cd.push(0);
        let team_off = cd.len() as u32;
        cd[48..52].copy_from_slice(&team_off.to_be_bytes());
        cd.extend_from_slice(team_id.as_bytes());
        cd.push(0);
        let cd_len = cd.len() as u32;
        cd[4..8].copy_from_slice(&cd_len.to_be_bytes());

        let mut blobs: Vec<(u32, Vec<u8>)> = vec![(0, cd)];
        if let Some(ent) = entitlement {
            let xml = format!("<dict><key>{ent}</key><true/></dict>");
            let mut eb = vec![0u8; 8];
            eb[0..4].copy_from_slice(&0xfade_7171u32.to_be_bytes());
            eb.extend_from_slice(xml.as_bytes());
            let elen = eb.len() as u32;
            eb[4..8].copy_from_slice(&elen.to_be_bytes());
            blobs.push((5, eb));
        }

        let hdr_len = 12 + blobs.len() * 8;
        let mut sb = vec![0u8; hdr_len];
        sb[0..4].copy_from_slice(&0xfade_0cc0u32.to_be_bytes());
        sb[8..12].copy_from_slice(&(blobs.len() as u32).to_be_bytes());
        let mut cur_off = hdr_len as u32;
        for (i, (slot, blob)) in blobs.iter().enumerate() {
            sb[12 + i * 8..12 + i * 8 + 4].copy_from_slice(&slot.to_be_bytes());
            sb[12 + i * 8 + 4..12 + i * 8 + 8].copy_from_slice(&cur_off.to_be_bytes());
            cur_off += blob.len() as u32;
        }
        for (_, blob) in blobs {
            sb.extend_from_slice(&blob);
        }
        let sb_len = sb.len() as u32;
        sb[4..8].copy_from_slice(&sb_len.to_be_bytes());

        let dataoff = (b.len() + 16) as u32;
        let mut cs = vec![0u8; 16];
        cs[0..4].copy_from_slice(&0x1du32.to_le_bytes());
        cs[4..8].copy_from_slice(&16u32.to_le_bytes());
        cs[8..12].copy_from_slice(&dataoff.to_le_bytes());
        cs[12..16].copy_from_slice(&sb_len.to_le_bytes());
        b.extend_from_slice(&cs);
        b.extend_from_slice(&sb);
    }
    b
}

pub fn build_fat_asymmetric() -> Vec<u8> {
    let s1 = build_macho64(true);
    let mut s2 = build_macho64(false);
    s2[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // x86_64 unsigned!

    let mut fat = vec![0u8; 8 + 40];
    fat[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat[4..8].copy_from_slice(&2u32.to_be_bytes());

    let off1 = fat.len() as u32;
    let sz1 = s1.len() as u32;
    fat.extend_from_slice(&s1);
    let off2 = fat.len() as u32;
    let sz2 = s2.len() as u32;
    fat.extend_from_slice(&s2);

    fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    fat[16..20].copy_from_slice(&off1.to_be_bytes());
    fat[20..24].copy_from_slice(&sz1.to_be_bytes());

    fat[28..32].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat[36..40].copy_from_slice(&off2.to_be_bytes());
    fat[40..44].copy_from_slice(&sz2.to_be_bytes());
    fat
}

pub fn build_pe64_full(rwx: bool, upx: bool, overlay_len: usize) -> Vec<u8> {
    let mut b = vec![0u8; 0x80];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b.extend_from_slice(b"PE\0\0");

    let mut coff = vec![0u8; 20];
    coff[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    coff[2..4].copy_from_slice(&1u16.to_le_bytes());
    coff[16..18].copy_from_slice(&240u16.to_le_bytes());
    b.extend_from_slice(&coff);

    let mut opt = vec![0u8; 240];
    opt[0..2].copy_from_slice(&0x20bu16.to_le_bytes());
    let dll_chars: u16 = 0x0020 | 0x0040 | 0x0100 | 0x4000;
    opt[70..72].copy_from_slice(&dll_chars.to_le_bytes());
    b.extend_from_slice(&opt);

    let mut sec = vec![0u8; 40];
    if upx {
        sec[0..4].copy_from_slice(b"UPX0");
    } else {
        sec[0..5].copy_from_slice(b".text");
    }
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
    if overlay_len > 0 {
        b.extend(vec![0x42u8; overlay_len]);
    }
    b
}

pub fn build_elf64_glibc(glibc_ver: &str) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&62u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());

    let shstrtab_off = b.len() as u64;
    let shstrtab = b"\0.shstrtab\0.dynstr\0.gnu.version_r\0";
    let shstrtab_sz = shstrtab.len() as u64;
    b.extend_from_slice(shstrtab);

    let dynstr_off = b.len() as u64;
    let mut dynstr = b"\0libc.so.6\0".to_vec();
    let ver_off = dynstr.len() as u32;
    dynstr.extend_from_slice(glibc_ver.as_bytes());
    dynstr.push(0);
    let dynstr_sz = dynstr.len() as u64;
    b.extend_from_slice(&dynstr);

    // Elf64_Verneed (16B) + Elf64_Vernaux (16B)
    let verneed_off = b.len() as u64;
    let mut vn = vec![0u8; 32];
    vn[0..2].copy_from_slice(&1u16.to_le_bytes()); // vn_version
    vn[2..4].copy_from_slice(&1u16.to_le_bytes()); // vn_cnt
    vn[4..8].copy_from_slice(&1u32.to_le_bytes()); // vn_file -> libc.so.6
    vn[8..12].copy_from_slice(&16u32.to_le_bytes()); // vn_aux
    vn[12..16].copy_from_slice(&0u32.to_le_bytes()); // vn_next
    vn[16 + 8..16 + 12].copy_from_slice(&ver_off.to_le_bytes()); // vna_name
    vn[16 + 12..16 + 16].copy_from_slice(&0u32.to_le_bytes()); // vna_next
    let verneed_sz = vn.len() as u64;
    b.extend_from_slice(&vn);

    let shoff = b.len() as u64;
    b[40..48].copy_from_slice(&shoff.to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&4u16.to_le_bytes());
    b[62..64].copy_from_slice(&1u16.to_le_bytes());

    let push_sh = |buf: &mut Vec<u8>, name: u32, typ: u32, off: u64, sz: u64, link: u32| {
        let mut s = vec![0u8; 64];
        s[0..4].copy_from_slice(&name.to_le_bytes());
        s[4..8].copy_from_slice(&typ.to_le_bytes());
        s[24..32].copy_from_slice(&off.to_le_bytes());
        s[32..40].copy_from_slice(&sz.to_le_bytes());
        s[40..44].copy_from_slice(&link.to_le_bytes());
        buf.extend_from_slice(&s);
    };
    push_sh(&mut b, 0, 0, 0, 0, 0);
    push_sh(&mut b, 1, 3, shstrtab_off, shstrtab_sz, 0);
    push_sh(&mut b, 11, 3, dynstr_off, dynstr_sz, 0);
    push_sh(&mut b, 19, 0x6fff_fffe, verneed_off, verneed_sz, 2);
    b
}

pub fn build_macho64_chained(minos: u32, import_sym: &str) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    b[16..20].copy_from_slice(&3u32.to_le_bytes()); // LC_UUID, LC_BUILD_VERSION, LC_DYLD_CHAINED_FIXUPS
    b[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes());

    // LC_UUID (24 bytes)
    let mut uuid = vec![0u8; 24];
    uuid[0..4].copy_from_slice(&0x1bu32.to_le_bytes());
    uuid[4..8].copy_from_slice(&24u32.to_le_bytes());
    uuid[8..24].copy_from_slice(&[
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ]);
    b.extend_from_slice(&uuid);

    // LC_BUILD_VERSION (24 bytes)
    let mut bv = vec![0u8; 24];
    bv[0..4].copy_from_slice(&0x32u32.to_le_bytes());
    bv[4..8].copy_from_slice(&24u32.to_le_bytes());
    bv[8..12].copy_from_slice(&1u32.to_le_bytes()); // macOS
    bv[12..16].copy_from_slice(&minos.to_le_bytes());
    bv[16..20].copy_from_slice(&0x000f_0000u32.to_le_bytes()); // sdk 15.0
    b.extend_from_slice(&bv);

    // dyld_chained_fixups_header (28B) + 1 import entry (4B) + symbols pool
    let mut fixups = vec![0u8; 28];
    let imports_off = 28u32;
    let symbols_off = 32u32;
    fixups[8..12].copy_from_slice(&imports_off.to_le_bytes());
    fixups[12..16].copy_from_slice(&symbols_off.to_le_bytes());
    fixups[16..20].copy_from_slice(&1u32.to_le_bytes()); // imports_count
    fixups[20..24].copy_from_slice(&1u32.to_le_bytes()); // DYLD_CHAINED_IMPORT (4B)
    let sym_name_off = 1u32;
    let imp_word = sym_name_off << 9;
    fixups.extend_from_slice(&imp_word.to_le_bytes());
    fixups.push(0); // empty string at offset 0
    fixups.extend_from_slice(b"_");
    fixups.extend_from_slice(import_sym.as_bytes());
    fixups.push(0);

    let dataoff = (b.len() + 16) as u32;
    let datasize = fixups.len() as u32;
    let mut lc_cf = vec![0u8; 16];
    lc_cf[0..4].copy_from_slice(&0x8000_0034u32.to_le_bytes());
    lc_cf[4..8].copy_from_slice(&16u32.to_le_bytes());
    lc_cf[8..12].copy_from_slice(&dataoff.to_le_bytes());
    lc_cf[12..16].copy_from_slice(&datasize.to_le_bytes());
    b.extend_from_slice(&lc_cf);
    b.extend_from_slice(&fixups);
    b
}

pub fn build_pe64_signed(cn: &str) -> Vec<u8> {
    let mut b = build_pe64_full(false, false, 0);
    // Build a minimal DER SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String(cn) } } }
    let oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut cn_tlv = vec![0x0c, cn.len() as u8];
    cn_tlv.extend_from_slice(cn.as_bytes());
    let mut atv = vec![0x30, (oid.len() + cn_tlv.len()) as u8];
    atv.extend_from_slice(&oid);
    atv.extend_from_slice(&cn_tlv);
    let mut rdn = vec![0x31, atv.len() as u8];
    rdn.extend_from_slice(&atv);
    let mut name = vec![0x30, rdn.len() as u8];
    name.extend_from_slice(&rdn);

    // WIN_CERTIFICATE (8B header + DER payload)
    let cert_off = b.len() as u32;
    let cert_sz = (8 + name.len()) as u32;
    b.extend_from_slice(&cert_sz.to_le_bytes());
    b.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
    b.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
    b.extend_from_slice(&name);

    // Patch Security DataDirectory[4]: pe_off=0x80, coff=0x84, opt=0x98, data_dir=0x98+112=0x108
    let sec_dir_off = 0x108 + 4 * 8;
    b[sec_dir_off..sec_dir_off + 4].copy_from_slice(&cert_off.to_le_bytes());
    b[sec_dir_off + 4..sec_dir_off + 8].copy_from_slice(&cert_sz.to_le_bytes());
    b
}
