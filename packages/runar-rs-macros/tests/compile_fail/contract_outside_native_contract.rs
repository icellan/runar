use runar_lang_macros::contract;

#[contract]
pub struct Counter {
    pub count: i64,
}

fn main() {}
