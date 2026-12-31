runar_lang_macros::__native_contract! {
    (crate) mod contract {
        #[contract]
        pub struct Counter {
            pub count: i64,
        }

        impl Counter {
            pub fn check(&self) {
                debug_assert!(self.count >> 1 == 5);
            }
        }
    }
}

fn main() {}
