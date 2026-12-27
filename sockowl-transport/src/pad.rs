//! Padding of frames to size classes.
//!
//! Every frame is padded with zeros to the smallest size class that holds
//! it, before encryption. So an observer sees only the class of each
//! message, not its exact size. The receiver reads the body length from
//! the encrypted frame header and checks that every padding byte is zero.
//!
//! The classes are a setting ([`SizeClasses`]); the default is 1, 4, 16
//! and 32 KiB. The receiver does not check that a frame has the size of
//! one of its own classes: the classes of the two sides may differ, and
//! the padding only protects the sender.

use sockowl_proto::limits::{FRAME_HEADER, MAX_FRAME};

use crate::frame::FrameError;

/// The default size classes in bytes: 1, 4, 16 and 32 KiB.
pub const DEFAULT_CLASSES: [usize; 4] = [1024, 4 * 1024, 16 * 1024, 32 * 1024];

/// Smallest allowed size class. It holds a frame header and a short body.
pub const MIN_CLASS: usize = 64;

/// Most size classes.
pub const MAX_CLASSES: usize = 8;

const _: () = assert!(MIN_CLASS > FRAME_HEADER);
const _: () = assert!(DEFAULT_CLASSES[DEFAULT_CLASSES.len() - 1] == MAX_FRAME);

/// The size classes of the frames, in bytes, strictly increasing. Each
/// is at least [`MIN_CLASS`] and at most [`MAX_FRAME`]; there are 1 to
/// [`MAX_CLASSES`] of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SizeClasses {
    classes: Vec<usize>,
}

impl Default for SizeClasses {
    fn default() -> SizeClasses {
        SizeClasses {
            classes: DEFAULT_CLASSES.to_vec(),
        }
    }
}

impl SizeClasses {
    /// Checks and keeps `classes`. Error [`FrameError::Settings`] if one
    /// rule of the type is broken.
    pub fn new(classes: &[usize]) -> Result<SizeClasses, FrameError> {
        if classes.is_empty() || classes.len() > MAX_CLASSES {
            return Err(FrameError::Settings);
        }
        if classes
            .iter()
            .any(|&c| !(MIN_CLASS..=MAX_FRAME).contains(&c))
        {
            return Err(FrameError::Settings);
        }
        if classes.windows(2).any(|w| w[0] >= w[1]) {
            return Err(FrameError::Settings);
        }
        Ok(SizeClasses {
            classes: classes.to_vec(),
        })
    }

    /// The smallest class.
    pub fn smallest(&self) -> usize {
        self.classes[0]
    }

    /// The largest class. A large update is split into frames of this
    /// size plus one padded rest.
    pub fn largest(&self) -> usize {
        self.classes[self.classes.len() - 1]
    }

    /// The smallest class that holds `len` bytes, or `None` if `len` is
    /// larger than the largest class.
    pub fn class_for(&self, len: usize) -> Option<usize> {
        self.classes.iter().copied().find(|&c| c >= len)
    }

    pub fn as_slice(&self) -> &[usize] {
        &self.classes
    }
}

/// True if every byte of `padding` is zero. It reads every byte, so the
/// time does not show where a non-zero byte is.
pub fn is_zero(padding: &[u8]) -> bool {
    padding.iter().fold(0u8, |acc, &b| acc | b) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_classes() {
        let c = SizeClasses::default();
        assert_eq!(c.as_slice(), &[1024, 4096, 16384, 32768]);
        assert_eq!(c.smallest(), 1024);
        assert_eq!(c.largest(), MAX_FRAME);
    }

    #[test]
    fn class_for_every_border() {
        let c = SizeClasses::default();
        assert_eq!(c.class_for(0), Some(1024));
        assert_eq!(c.class_for(1), Some(1024));
        for (i, &class) in DEFAULT_CLASSES.iter().enumerate() {
            assert_eq!(c.class_for(class - 1), Some(class));
            assert_eq!(c.class_for(class), Some(class));
            assert_eq!(c.class_for(class + 1), DEFAULT_CLASSES.get(i + 1).copied());
        }
        assert_eq!(c.class_for(usize::MAX), None);
    }

    #[test]
    fn bad_classes_are_refused() {
        assert!(SizeClasses::new(&[]).is_err());
        assert!(SizeClasses::new(&[MIN_CLASS - 1]).is_err());
        assert!(SizeClasses::new(&[MAX_FRAME + 1]).is_err());
        assert!(SizeClasses::new(&[1024, 1024]).is_err());
        assert!(SizeClasses::new(&[4096, 1024]).is_err());
        assert!(SizeClasses::new(&[64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384]).is_err());
        assert!(SizeClasses::new(&[MIN_CLASS]).is_ok());
        assert!(SizeClasses::new(&[MAX_FRAME]).is_ok());
    }

    #[test]
    fn zero_check() {
        assert!(is_zero(&[]));
        assert!(is_zero(&[0; 100]));
        let mut b = [0u8; 100];
        b[99] = 1;
        assert!(!is_zero(&b));
    }
}
