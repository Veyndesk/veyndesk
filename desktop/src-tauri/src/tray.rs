//! Tray (notification area / menu bar) icon, "keep running when the window is closed", and
//! "start with the computer".
//!
//! Closing the window only hides it: the PC stays reachable and Accept/Deny prompts still pop
//! up. Quitting is done from the tray menu. If the tray icon can't be created (e.g. a Linux
//! desktop without an indicator area), closing the window quits as before, so the app is
//! never left running with no way back.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde::Deserialize;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_autostart::ManagerExt as _;
use tauri_plugin_notification::NotificationExt as _;

/// Passed by the login-time launch: start in the tray, without showing the window.
pub const HIDDEN_ARG: &str = "--hidden";

/// Menu and tooltip texts, sent by the UI in the user's language (English until then).
#[derive(Clone, Deserialize)]
pub struct Labels {
    pub show: String,
    pub id: String,
    pub sessions: String,
    pub disconnect_all: String,
    pub autostart: String,
    pub quit: String,
    pub still_running_title: String,
    pub still_running_body: String,
}

impl Default for Labels {
    fn default() -> Self {
        Labels {
            show: "Open Veyndesk".into(),
            id: "ID: {id}".into(),
            sessions: "{n} active connection(s)".into(),
            disconnect_all: "Disconnect everyone".into(),
            autostart: "Start with the computer".into(),
            quit: "Quit Veyndesk".into(),
            still_running_title: "Veyndesk is still running".into(),
            still_running_body: "This computer can still be reached. Use the Veyndesk icon to open it again or to quit."
                .into(),
        }
    }
}

struct Items<R: Runtime> {
    icon: TrayIcon<R>,
    show: MenuItem<R>,
    id: MenuItem<R>,
    disconnect: MenuItem<R>,
    autostart: CheckMenuItem<R>,
    quit: MenuItem<R>,
}

#[derive(Default)]
struct View {
    labels: Labels,
    id: Option<String>,
    sessions: BTreeSet<u32>,
}

/// Managed state: the tray items (if the tray could be created) and what they show.
pub struct Tray<R: Runtime> {
    items: Mutex<Option<Items<R>>>,
    view: Mutex<View>,
    quitting: AtomicBool,
}

impl<R: Runtime> Tray<R> {
    pub fn new() -> Self {
        Tray { items: Mutex::new(None), view: Mutex::new(View::default()), quitting: AtomicBool::new(false) }
    }
}

pub fn show_main<R: Runtime>(app: &AppHandle<R>) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Create the tray icon. Returns false if the platform has no tray.
pub fn create<R: Runtime>(app: &AppHandle<R>) -> bool {
    match build(app) {
        Ok(items) => {
            *app.state::<Tray<R>>().items.lock().unwrap() = Some(items);
            refresh(app);
            true
        }
        Err(e) => {
            eprintln!("tray icon unavailable: {e}");
            false
        }
    }
}

fn build<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<Items<R>> {
    let show = MenuItem::with_id(app, "show", "", true, None::<&str>)?;
    let id = MenuItem::with_id(app, "id", "", false, None::<&str>)?;
    let disconnect = MenuItem::with_id(app, "disconnect", "", false, None::<&str>)?;
    let autostart = CheckMenuItem::with_id(app, "autostart", "", true, autostart_enabled(app), None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[
            &show,
            &id,
            &PredefinedMenuItem::separator(app)?,
            &disconnect,
            &autostart,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )?;
    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("Veyndesk")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| match ev.id().as_ref() {
            "show" => show_main(app),
            "disconnect" => {
                let _ = app.state::<crate::AppState>().cmd.send(veyndesk_host::HostCommand::DisconnectAll);
            }
            "autostart" => {
                let on = !autostart_enabled(app);
                let _ = set_autostart(app, on);
            }
            "quit" => quit_app(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            // Windows / Linux: a left click opens the window, the right click shows the menu.
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    let icon = builder.build(app)?;
    Ok(Items { icon, show, id, disconnect, autostart, quit })
}

/// Redraw the tray texts from the current state.
fn refresh<R: Runtime>(app: &AppHandle<R>) {
    let tray = app.state::<Tray<R>>();
    let items = tray.items.lock().unwrap();
    let Some(items) = items.as_ref() else { return };
    let view = tray.view.lock().unwrap();
    let l = &view.labels;
    let id = view.id.as_deref().map(crate::fmt_id);
    let n = view.sessions.len();
    let _ = items.show.set_text(&l.show);
    let _ = items.id.set_text(l.id.replace("{id}", id.as_deref().unwrap_or("…")));
    let _ = items.disconnect.set_text(&l.disconnect_all);
    let _ = items.disconnect.set_enabled(n > 0);
    let _ = items.autostart.set_text(&l.autostart);
    let _ = items.autostart.set_checked(autostart_enabled(app));
    let _ = items.quit.set_text(&l.quit);
    let mut tip = "Veyndesk".to_string();
    if let Some(id) = &id {
        tip += &format!(" — {}", l.id.replace("{id}", id));
    }
    if n > 0 {
        tip += &format!("\n{}", l.sessions.replace("{n}", &n.to_string()));
    }
    let _ = items.icon.set_tooltip(Some(tip));
}

pub fn set_labels<R: Runtime>(app: &AppHandle<R>, labels: Labels) {
    app.state::<Tray<R>>().view.lock().unwrap().labels = labels;
    refresh(app);
}

/// (Re)registered with the server: new ID, and no session survived the reconnect.
pub fn set_id<R: Runtime>(app: &AppHandle<R>, id: &str) {
    {
        let tray = app.state::<Tray<R>>();
        let mut view = tray.view.lock().unwrap();
        view.id = Some(id.to_string());
        view.sessions.clear();
    }
    refresh(app);
}

/// Lost the server: every session is gone.
pub fn offline<R: Runtime>(app: &AppHandle<R>) {
    app.state::<Tray<R>>().view.lock().unwrap().sessions.clear();
    refresh(app);
}

pub fn session<R: Runtime>(app: &AppHandle<R>, sid: u32, active: bool) {
    {
        let tray = app.state::<Tray<R>>();
        let mut view = tray.view.lock().unwrap();
        if active {
            view.sessions.insert(sid);
        } else {
            view.sessions.remove(&sid);
        }
    }
    refresh(app);
}

pub fn quit_app<R: Runtime>(app: &AppHandle<R>) {
    app.state::<Tray<R>>().quitting.store(true, Ordering::SeqCst);
    app.exit(0);
}

/// The window's close button: hide to the tray if there is one. Returns true if handled.
pub fn hide_on_close<R: Runtime>(window: &tauri::Window<R>) -> bool {
    let app = window.app_handle();
    let tray = app.state::<Tray<R>>();
    if window.label() != "main" || tray.quitting.load(Ordering::SeqCst) || tray.items.lock().unwrap().is_none() {
        return false;
    }
    let _ = window.hide();
    // Say it once, so closing the window doesn't look like quitting.
    if let Some(marker) = marker(app, "tray-notice-shown") {
        if !marker.exists() {
            let _ = std::fs::write(&marker, b"");
            let l = tray.view.lock().unwrap().labels.clone();
            let _ = app.notification().builder().title(&l.still_running_title).body(&l.still_running_body).show();
        }
    }
    true
}

fn marker<R: Runtime>(app: &AppHandle<R>, name: &str) -> Option<PathBuf> {
    let dir = app.path().app_config_dir().ok()?;
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir.join(name))
}

pub fn autostart_enabled<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.autolaunch().is_enabled().unwrap_or(false)
}

pub fn set_autostart<R: Runtime>(app: &AppHandle<R>, on: bool) -> Result<(), String> {
    let r = if on { app.autolaunch().enable() } else { app.autolaunch().disable() };
    refresh(app);
    r.map_err(|e| e.to_string())
}

/// "Start with the computer" is on by default: turn it on the first time the app runs.
/// Not in debug builds, which would register the development binary.
pub fn default_autostart<R: Runtime>(app: &AppHandle<R>) {
    if cfg!(debug_assertions) {
        return;
    }
    if let Some(marker) = marker(app, "autostart-default-applied") {
        if !marker.exists() {
            if let Err(e) = set_autostart(app, true) {
                eprintln!("cannot enable start with the computer: {e}");
            }
            let _ = std::fs::write(&marker, b"");
        }
    }
}
