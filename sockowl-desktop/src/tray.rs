//! The tray icon: a StatusNotifierItem over the session bus through
//! `ksni`. See "Tray icon" in `docs/DESKTOP-UI.md`.
//!
//! Optional: without a tray host the window works as before. The tray
//! shows counts only (other processes of the session can read the
//! session bus), its menu changes no state, and it never notifies: that
//! stays in `sockowl-notify`.

use std::{
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use ksni::{Icon, MenuItem, Status, ToolTip, blocking::TrayMethods, menu::StandardItem};

/// What the tray shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Model {
    /// Open questions; 0 while the daemon is not connected.
    pub questions: usize,
    /// The window has no connection to `sockowld`.
    pub offline: bool,
}

/// Receives the tray's actions.
type OnAction = Arc<dyn Fn(Action) + Send + Sync>;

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

/// The shortest time between two raises of the window.
pub const RAISE_GAP: Duration = Duration::from_millis(300);

/// Drops a raise (a tray click, a second start) that comes less than
/// [`RAISE_GAP`] after the last one, so a process of the session cannot
/// keep taking the focus with a loop.
#[derive(Debug, Default)]
pub struct Raises {
    last: Option<Instant>,
}

impl Raises {
    /// True: raise now. Only a raise that runs counts as the last one.
    pub fn allow(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|l| now.saturating_duration_since(l) < RAISE_GAP)
        {
            return false;
        }
        self.last = Some(now);
        true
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
    on_action: OnAction,
    online: Arc<Online>,
}

/// Puts the tray's availability in one order. The tray host's callbacks
/// (on a `ksni` thread) and the start and end of the service (on the
/// `tray` thread) post [`Action::Online`] under one lock, so the window
/// gets them in the order they happened, and the last one is the state.
struct Online {
    state: Mutex<OnlineState>,
    on_action: OnAction,
}

#[derive(Default)]
struct OnlineState {
    /// `spawn` returned the handle.
    started: bool,
    /// `spawn` failed or the service ended: no icon from now on.
    ended: bool,
    /// The last word of the tray host, if any.
    host: Option<bool>,
}

impl Online {
    fn new(on_action: OnAction) -> Self {
        Online {
            state: Mutex::default(),
            on_action,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, OnlineState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The tray host went away (false) or came back (true). Before the
    /// start it is only kept for [`Online::started`].
    fn host(&self, on: bool) {
        let mut s = self.lock();
        s.host = Some(on);
        if s.started && !s.ended {
            (self.on_action)(Action::Online(on));
        }
    }

    /// `spawn` worked: on, unless the host went away in the meantime.
    fn started(&self) {
        let mut s = self.lock();
        s.started = true;
        if !s.ended {
            (self.on_action)(Action::Online(s.host.unwrap_or(true)));
        }
    }

    /// No tray from now on; later host callbacks post nothing.
    fn ended(&self) {
        let mut s = self.lock();
        if !s.ended {
            s.ended = true;
            (self.on_action)(Action::Online(false));
        }
    }
}

/// Ends the availability when the `tray` thread ends, however it ends.
struct EndGuard(Arc<Online>);

impl Drop for EndGuard {
    fn drop(&mut self) {
        self.0.ended();
    }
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
        self.online.host(false);
        // Keep the service: the icon comes back with the tray host.
        true
    }

    fn tray_available(&self) {
        self.online.host(true);
    }
}

/// Starts the tray on its own thread; `on_action` runs on the `tray`
/// thread or a `ksni` thread. `Online(true)` comes only after the icon is
/// up; when the tray thread ends (no tray host, no session bus, the
/// service ended) `Online(false)` comes last. Without a tray host it says
/// so once on stderr. Send the newest [`Model`] through the returned
/// sender; the thread skips models it had no time for, so the window never
/// waits on the session bus.
pub fn start(
    icons: Icons,
    on_action: impl Fn(Action) + Send + Sync + 'static,
) -> mpsc::Sender<Model> {
    let (tx, rx) = mpsc::channel::<Model>();
    let on_action: OnAction = Arc::new(on_action);
    let spawned = std::thread::Builder::new()
        .name("tray".into())
        .spawn(move || {
            let online = Arc::new(Online::new(on_action.clone()));
            let _end = EndGuard(online.clone());
            let tray = Tray {
                model: Model::default(),
                icons,
                on_action,
                online: online.clone(),
            };
            let handle = match tray.spawn() {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("sockowl-desktop: no tray icon ({e}); closing the window quits");
                    return;
                }
            };
            online.started();
            while let Ok(mut m) = rx.recv() {
                while let Ok(newer) = rx.try_recv() {
                    m = newer;
                }
                if handle.update(|t| t.model = m).is_none() {
                    eprintln!("sockowl-desktop: the tray icon ended; closing the window quits");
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

    fn recorder() -> (OnAction, Arc<Mutex<Vec<Action>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (Arc::new(move |a| s.lock().unwrap().push(a)), seen)
    }

    fn tray(model: Model) -> (Tray, Arc<Mutex<Vec<Action>>>) {
        let (on_action, seen) = recorder();
        let t = Tray {
            model,
            icons: Icons::default(),
            online: Arc::new(Online::new(on_action.clone())),
            on_action,
        };
        (t, seen)
    }

    #[test]
    fn raises_are_spaced() {
        let t = Instant::now();
        let mut r = Raises::default();
        assert!(r.allow(t));
        assert!(!r.allow(t + RAISE_GAP / 2));
        // A dropped raise does not push the next one out.
        assert!(r.allow(t + RAISE_GAP));
        assert!(!r.allow(t + RAISE_GAP + RAISE_GAP / 3));
        assert!(!r.allow(t + RAISE_GAP + RAISE_GAP * 2 / 3));
        assert!(r.allow(t + RAISE_GAP * 2));
    }

    #[test]
    fn availability_has_one_order() {
        let on = |v| Action::Online(v);
        // The host goes away while `spawn` runs: off, not on.
        let (a, seen) = recorder();
        let o = Online::new(a);
        o.host(false);
        assert!(seen.lock().unwrap().is_empty());
        o.started();
        o.host(true);
        o.host(false);
        assert_eq!(*seen.lock().unwrap(), [on(false), on(true), on(false)]);
        // The service ends: off, once; the host posts nothing after it.
        let (a, seen) = recorder();
        let o = Arc::new(Online::new(a));
        o.started();
        drop(EndGuard(o.clone()));
        o.host(true);
        o.ended();
        assert_eq!(*seen.lock().unwrap(), [on(true), on(false)]);
        // `spawn` failed: off only.
        let (a, seen) = recorder();
        let o = Arc::new(Online::new(a));
        drop(EndGuard(o.clone()));
        o.started();
        assert_eq!(*seen.lock().unwrap(), [on(false)]);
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
