//! The part of `sockowl-desktop` without Slint that only the desktop
//! needs: the single instance and the tray icon. The connection to
//! `sockowld` and the state the window shows are in `sockowl-client`.
//! Tested without a display.

pub mod instance;
pub mod tray;
