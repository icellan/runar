runar_lang_macros::__native_contract! {
    (crate) mod contract {
        #[contract]
        pub struct Counter {
            pub count: i64,
        }

        impl Counter {
            pub fn check(&self) -> bool {
                match self.count {
                    5 => true,
                    _ => false,
                }
            }
        }
    }
}

fn main() {}
