//! The tray icon: a StatusNotifierItem over the session bus through
//! `ksni`. See "Tray icon" in `docs/DESKTOP-UI.md`.
//!
//! Optional: without a tray host the window works as before. The tray
//! shows counts only (other processes of the session can read the
//! session bus), its menu changes no state, and it never notifies: that
//! stays in `sockowl-notify`.

use std::sync::{Arc, mpsc};

use ksni::{Icon, MenuItem, Status, ToolTip, blocking::TrayMethods, menu::StandardItem};

/// What the tray shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Model {
    /// Open questions; 0 while the daemon is not connected.
    pub questions: usize,
    /// The window has no connection to `sockowld`.
    pub offline: bool,
}

/// What a click in the tray asks of the window. No variant sends a
/// request to `sockowld`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Show and raise the window.
    Open,
    /// Show the window at the first open question.
    Questions,
    /// End the program.
    Quit,
    /// The tray host came back (true) or went away (false).
    Online(bool),
}

impl Model {
    /// The title and the tooltip: counts only.
    pub fn title(&self) -> String {
        match (self.offline, self.questions) {
            (true, _) => "sockowl: not connected to sockowld".into(),
            (false, 0) => "sockowl".into(),
            (false, n) => format!("sockowl: {}", questions_label(n)),
        }
    }

    /// The menu: labels and what they do.
    pub fn menu(&self) -> Vec<(String, Action)> {
        let mut items = vec![("Open sockowl".to_string(), Action::Open)];
        if self.questions > 0 {
            items.push((questions_label(self.questions), Action::Questions));
        }
        items.push(("Quit".into(), Action::Quit));
        items
    }
}

fn questions_label(n: usize) -> String {
    match n {
        1 => "1 open question".into(),
        n => format!("{n} open questions"),
    }
}

/// The icon in its three states, each in the sizes of `SIZES`.
#[derive(Clone, Debug, Default)]
pub struct Icons {
    pub normal: Vec<Icon>,
    /// With a dot: a question is open.
    pub attention: Vec<Icon>,
    /// Grey: no connection to the daemon.
    pub offline: Vec<Icon>,
}

/// The icon sizes sent to the tray host; it picks one or scales.
pub const SIZES: [usize; 2] = [32, 64];

impl Icons {
    /// From RGBA pixels (row by row, 4 bytes each), for example the
    /// window icon.
    pub fn from_rgba(rgba: &[u8], width: usize, height: usize) -> Icons {
        let mut out = Icons::default();
        if width == 0 || height == 0 || rgba.len() != width * height * 4 {
            return out;
        }
        for size in SIZES {
            let px = scale(rgba, width, height, size);
            out.normal.push(argb(&px, size));
            out.attention.push(argb(&dot(&px, size), size));
            out.offline.push(argb(&grey(&px), size));
        }
        out
    }
}

/// Box filter from `width` x `height` to `size` x `size`.
fn scale(rgba: &[u8], width: usize, height: usize, size: usize) -> Vec<[u8; 4]> {
    let mut out = Vec::with_capacity(size * size);
    for ty in 0..size {
        let (y0, y1) = (
            ty * height / size,
            ((ty + 1) * height / size).max(ty * height / size + 1),
        );
        for tx in 0..size {
            let (x0, x1) = (
                tx * width / size,
                ((tx + 1) * width / size).max(tx * width / size + 1),
            );
            let mut sum = [0u64; 4];
            for y in y0..y1.min(height) {
                for x in x0..x1.min(width) {
                    let i = (y * width + x) * 4;
                    for (s, v) in sum.iter_mut().zip(&rgba[i..i + 4]) {
                        *s += u64::from(*v);
                    }
                }
            }
            let n = ((y1.min(height) - y0) * (x1.min(width) - x0)).max(1) as u64;
            out.push(sum.map(|s| (s / n) as u8));
        }
    }
    out
}

/// ARGB32 in network byte order, as StatusNotifierItem wants it.
fn argb(px: &[[u8; 4]], size: usize) -> Icon {
    Icon {
        width: size as i32,
        height: size as i32,
        data: px
            .iter()
            .flat_map(|[r, g, b, a]| [*a, *r, *g, *b])
            .collect(),
    }
}

fn grey(px: &[[u8; 4]]) -> Vec<[u8; 4]> {
    px.iter()
        .map(|[r, g, b, a]| {
            let l = ((u32::from(*r) * 30 + u32::from(*g) * 59 + u32::from(*b) * 11) / 100) as u8;
            // Lighter too, so it reads as "off" on dark and light panels.
            let l = l / 2 + 64;
            [l, l, l, *a]
        })
        .collect()
}

/// The colour of the question dot (amber).
const DOT: [u8; 4] = [0xf5, 0x9e, 0x0b, 0xff];

/// A filled dot in the lower right corner.
fn dot(px: &[[u8; 4]], size: usize) -> Vec<[u8; 4]> {
    let r = size as f32 * 0.22;
    let (cx, cy) = (size as f32 - r - 1.0, size as f32 - r - 1.0);
    let mut out = px.to_vec();
    for y in 0..size {
        for x in 0..size {
            let (dx, dy) = (x as f32 + 0.5 - cx, y as f32 + 0.5 - cy);
            if dx * dx + dy * dy <= r * r {
                out[y * size + x] = DOT;
            }
        }
    }
    out
}

/// The `ksni` tray. Its callbacks only pass an [`Action`] on.
struct Tray {
    model: Model,
    icons: Icons,
    on_action: Arc<dyn Fn(Action) + Send + Sync>,
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "sockowl-desktop".into()
    }

    fn title(&self) -> String {
        self.model.title()
    }

    fn status(&self) -> Status {
        if self.model.questions > 0 {
            Status::NeedsAttention
        } else {
            Status::Active
        }
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        if self.model.offline {
            self.icons.offline.clone()
        } else {
            self.icons.normal.clone()
        }
    }

    fn attention_icon_pixmap(&self) -> Vec<Icon> {
        self.icons.attention.clone()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: self.model.title(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        (self.on_action)(Action::Open);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        self.model
            .menu()
            .into_iter()
            .map(|(label, action)| {
                StandardItem {
                    label,
                    activate: Box::new(move |t: &mut Self, _| (t.on_action)(action)),
                    ..Default::default()
                }
                .into()
            })
            .collect()
    }

    fn tray_unavailable(&self, _reason: ksni::Error) -> bool {
        (self.on_action)(Action::Online(false));
        // Keep the service: the icon comes back with the tray host.
        true
    }

    fn tray_available(&self) {
        (self.on_action)(Action::Online(true));
    }
}

/// Starts the tray on its own thread; `on_action` runs on a `ksni`
/// thread. Without a tray host it says so once on stderr and ends; then
/// `on_action` never runs. Send the newest [`Model`] through the returned
/// sender; the thread skips models it had no time for, so the window never
/// waits on the session bus.
pub fn start(
    icons: Icons,
    on_action: impl Fn(Action) + Send + Sync + 'static,
) -> mpsc::Sender<Model> {
    let (tx, rx) = mpsc::channel::<Model>();
    let on_action: Arc<dyn Fn(Action) + Send + Sync> = Arc::new(on_action);
    let spawned = std::thread::Builder::new()
        .name("tray".into())
        .spawn(move || {
            let tray = Tray {
                model: Model::default(),
                icons,
                on_action: on_action.clone(),
            };
            let handle = match tray.spawn() {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("sockowl-desktop: no tray icon ({e}); closing the window quits");
                    return;
                }
            };
            on_action(Action::Online(true));
            while let Ok(mut m) = rx.recv() {
                while let Ok(newer) = rx.try_recv() {
                    m = newer;
                }
                if handle.update(|t| t.model = m).is_none() {
                    return;
                }
            }
        });
    if let Err(e) = spawned {
        eprintln!("sockowl-desktop: no tray icon ({e}); closing the window quits");
    }
    tx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn tray(model: Model) -> (Tray, Arc<Mutex<Vec<Action>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let t = Tray {
            model,
            icons: Icons::default(),
            on_action: Arc::new(move |a| s.lock().unwrap().push(a)),
        };
        (t, seen)
    }

    #[test]
    fn menu_items_change_no_state() {
        use ksni::Tray as _;
        for model in [
            Model::default(),
            Model {
                questions: 3,
                offline: false,
            },
            Model {
                questions: 0,
                offline: true,
            },
        ] {
            let (mut t, seen) = tray(model);
            let items = t.menu();
            let labels: Vec<String> = model.menu().into_iter().map(|(l, _)| l).collect();
            assert_eq!(items.len(), labels.len());
            for item in &items {
                let MenuItem::Standard(item) = item else {
                    panic!("only plain items: {item:?}")
                };
                (item.activate)(&mut t, None);
            }
            // Each item only passes its action on: the tray's own state
            // stays, and no action sends a request.
            assert_eq!(t.model, model);
            let expected: Vec<Action> = model.menu().into_iter().map(|(_, a)| a).collect();
            assert_eq!(*seen.lock().unwrap(), expected);
            assert!(
                expected
                    .iter()
                    .all(|a| matches!(a, Action::Open | Action::Questions | Action::Quit))
            );
            t.activate(0, 0, None);
            assert_eq!(seen.lock().unwrap().last(), Some(&Action::Open));
            assert_eq!(t.model, model);
        }
    }

    #[test]
    fn counts_only() {
        let m = |questions, offline| Model { questions, offline };
        assert_eq!(m(0, false).title(), "sockowl");
        assert_eq!(m(1, false).title(), "sockowl: 1 open question");
        assert_eq!(m(2, false).title(), "sockowl: 2 open questions");
        assert_eq!(m(0, true).title(), "sockowl: not connected to sockowld");
        let labels = |m: Model| m.menu().into_iter().map(|(l, _)| l).collect::<Vec<_>>();
        assert_eq!(labels(m(0, false)), ["Open sockowl", "Quit"]);
        assert_eq!(
            labels(m(2, false)),
            ["Open sockowl", "2 open questions", "Quit"]
        );
        assert_eq!(
            m(2, false).menu()[1].1,
            Action::Questions,
            "the count opens the questions"
        );
    }

    #[test]
    fn icon_states() {
        use ksni::Tray as _;
        let (mut t, _) = tray(Model::default());
        t.icons = Icons::from_rgba(&[10, 20, 30, 255].repeat(128 * 128), 128, 128);
        assert_eq!(t.status(), Status::Active);
        assert_eq!(t.icon_pixmap()[0].data, t.icons.normal[0].data);
        t.model.questions = 1;
        assert_eq!(t.status(), Status::NeedsAttention);
        t.model = Model {
            questions: 0,
            offline: true,
        };
        assert_eq!(t.icon_pixmap()[0].data, t.icons.offline[0].data);
        assert_eq!(t.tool_tip().title, "sockowl: not connected to sockowld");
    }

    #[test]
    fn pixmaps() {
        // ARGB in network byte order.
        assert_eq!(argb(&[[1, 2, 3, 4]], 1).data, [4, 1, 2, 3]);
        // 2 x 2 to 1 x 1 averages.
        let px = scale(&[0, 0, 0, 255, 200, 100, 40, 255].repeat(2), 2, 2, 1);
        assert_eq!(px, [[100, 50, 20, 255]]);
        // Upscaling repeats a pixel.
        assert_eq!(scale(&[9, 8, 7, 6], 1, 1, 2), [[9, 8, 7, 6]; 4]);
        let icons = Icons::from_rgba(&[200, 10, 10, 255].repeat(256 * 256), 256, 256);
        for (i, size) in SIZES.into_iter().enumerate() {
            for set in [&icons.normal, &icons.attention, &icons.offline] {
                assert_eq!((set[i].width, set[i].height), (size as i32, size as i32));
                assert_eq!(set[i].data.len(), size * size * 4);
            }
            // The dot is in the lower right corner only.
            let at = |set: &Vec<Icon>, x: usize, y: usize| {
                let j = (y * size + x) * 4;
                set[i].data[j..j + 4].to_vec()
            };
            let (c, mid) = (size * 3 / 4, size / 2);
            assert_eq!(at(&icons.attention, c, c), [0xff, 0xf5, 0x9e, 0x0b]);
            assert_eq!(at(&icons.attention, 0, 0), at(&icons.normal, 0, 0));
            assert_eq!(at(&icons.attention, mid, mid), at(&icons.normal, mid, mid));
            // Grey: equal colour channels, alpha kept.
            let g = at(&icons.offline, 1, 1);
            assert_eq!((g[0], g[1] == g[2] && g[2] == g[3]), (255, true));
        }
        // A wrong buffer gives no icon, not a panic.
        assert!(Icons::from_rgba(&[0; 7], 2, 1).normal.is_empty());
    }
}
