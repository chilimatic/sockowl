//! Packet decoding: in `sockowl_client::decode` since U7.

pub use sockowl_client::decode::*;

#[cfg(test)]
pub mod tests {
    pub use sockowl_client::testdata::tcp_syn;
}
