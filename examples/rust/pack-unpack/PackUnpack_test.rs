runar::native_contract! {
    #[path = "PackUnpack.runar.rs"]
    mod contract;
}

use contract::*;

fn c() -> PackUnpack {
    PackUnpack { suffix: vec![0xaa] }
}

#[test]
fn test_pack_and_unpack() {
    c().check_pack(5, vec![0x05, 0xaa]);
    c().check_pack(0, vec![0xaa]);
    c().check_pack(-128, vec![0x80, 0x80, 0xaa]);
    c().check_unpack(vec![0x05, 0x00], 5);
}

#[test]
#[should_panic]
fn test_padded_encoding_rejected() {
    c().check_pack(5, vec![0x05, 0x00, 0xaa]);
}

#[test]
fn test_compile() {
    runar::compile_check(include_str!("PackUnpack.runar.rs"), "PackUnpack.runar.rs").unwrap();
}
