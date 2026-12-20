use std::env;
use std::fs;
use std::path::Path;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_res_entry(out: &mut Vec<u8>, res_type: u16, res_id: u16, data: &[u8]) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
    push_u32(out, data.len() as u32); // DataSize
    push_u32(out, 32); // HeaderSize (fixed 32 bytes for numeric Type & Name)
    push_u16(out, 0xFFFF);
    push_u16(out, res_type);
    push_u16(out, 0xFFFF);
    push_u16(out, res_id);
    push_u32(out, 0); // DataVersion
    push_u16(out, 0x1030); // MemoryFlags: MOVEABLE | PURE | DISCARDABLE
    push_u16(out, 0x0000); // LanguageId: Neutral
    push_u32(out, 0); // Version
    push_u32(out, 0); // Characteristics
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn append_ico(out: &mut Vec<u8>, ico_path: &Path, group_id: u16, next_icon_id: &mut u16) {
    let ico = fs::read(ico_path)
        .unwrap_or_else(|e| panic!("Nie można wczytać ikony {}: {}", ico_path.display(), e));
    assert!(ico.len() >= 6, "Nieprawidłowy plik ICO: {}", ico_path.display());
    let reserved = read_u16(&ico, 0);
    let ico_type = read_u16(&ico, 2);
    let count = read_u16(&ico, 4) as usize;
    assert!(
        reserved == 0 && ico_type == 1 && count > 0,
        "Nieprawidłowy nagłówek ICO: {}",
        ico_path.display()
    );
    assert!(ico.len() >= 6 + count * 16);

    let mut group_data = Vec::with_capacity(6 + count * 14);
    group_data.extend_from_slice(&ico[0..6]);

    for i in 0..count {
        let dir_off = 6 + i * 16;
        let bytes_in_res = read_u32(&ico, dir_off + 8) as usize;
        let image_offset = read_u32(&ico, dir_off + 12) as usize;
        assert!(
            image_offset + bytes_in_res <= ico.len(),
            "Uszkodzony wpis #{} w {}",
            i,
            ico_path.display()
        );

        let icon_id = *next_icon_id;
        *next_icon_id += 1;

        write_res_entry(
            out,
            RT_ICON,
            icon_id,
            &ico[image_offset..image_offset + bytes_in_res],
        );

        // GRPICONDIRENTRY: pierwsze 12 bajtów z ICONDIRENTRY + 2-bajtowe nID
        group_data.extend_from_slice(&ico[dir_off..dir_off + 12]);
        push_u16(&mut group_data, icon_id);
    }

    write_res_entry(out, RT_GROUP_ICON, group_id, &group_data);
}

fn main() {
    println!("cargo:rerun-if-changed=assets/blitz_app.ico");
    println!("cargo:rerun-if-changed=assets/blitz_archive.ico");
    println!("cargo:rerun-if-changed=assets/blitz_app_64.rgba");

    if env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }

    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let app_ico = Path::new(&manifest_dir).join("assets/blitz_app.ico");
    let arc_ico = Path::new(&manifest_dir).join("assets/blitz_archive.ico");

    // 32-bajtowy nagłówek pustego zasobu rozpoczynający każdy plik Windows .res
    let mut res = Vec::with_capacity(64 * 1024);
    push_u32(&mut res, 0);
    push_u32(&mut res, 32);
    push_u16(&mut res, 0xFFFF);
    push_u16(&mut res, 0);
    push_u16(&mut res, 0xFFFF);
    push_u16(&mut res, 0);
    push_u32(&mut res, 0);
    push_u16(&mut res, 0);
    push_u16(&mut res, 0);
    push_u32(&mut res, 0);
    push_u32(&mut res, 0);

    let mut next_icon_id = 1u16;
    // Grupa 1 (indeks 0 w .exe): ikona aplikacji BLITZ
    append_ico(&mut res, &app_ico, 1, &mut next_icon_id);
    // Grupa 2 (indeks 1 w .exe): ikona archiwów .blz
    append_ico(&mut res, &arc_ico, 2, &mut next_icon_id);

    let out_dir = env::var("OUT_DIR").unwrap();
    let res_path = Path::new(&out_dir).join("blitz_icons.res");
    fs::write(&res_path, &res).expect("Nie można zapisać pliku zasobów blitz_icons.res");

    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}
