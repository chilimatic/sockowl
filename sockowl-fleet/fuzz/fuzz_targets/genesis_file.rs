//! The manifest decoder that `sockowld` (root) runs on bytes from the
//! relay: the genesis file, the genesis map, its rules and the signature.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sockowl_fleet::manifest::UnpinnedGenesis;

fuzz_target!(|data: &[u8]| {
    let _ = UnpinnedGenesis::from_file(data);
});
