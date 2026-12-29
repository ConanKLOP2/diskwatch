//! The drawing and the effects around the selected row of the disk tables (D60): the "Hidden: x"
//! chips, the short notices, the right-click menu and the keyboard (Up / Down, Ctrl+C, Ctrl+G,
//! Esc). The state is `row_select::RowState`; the rows themselves are drawn in `app.rs`.

use crate::alerts::AlertAction;
use crate::app::PanelState;
use crate::clock::now_ms;
use crate::i18n::{t, Lang, Text};
use crate::model::{file_row_tsv, process_row_tsv};
use crate::row_select::{
    explorer_select_arg, file_name, goto_process, FileId, Goto, Menu, MenuTarget, Notice,
    NoticeKind, ProcId, Selection, NOTICE_MS,
};
use crate::source::DiskTables;
use crate::states::fill;
use crate::theme::{pal, secondary};
use eframe::egui::{self, Key, Modifiers, RichText, Ui};
use std::collections::HashMap;

/// What the menu needs from outside the panel: the alert list (for "Ignore alerts") and the
/// hook that shows a path in Explorer (so the checks never launch one).
pub struct RowEnv<'a> {
    pub alert_actions: &'a mut Vec<AlertAction>,
    pub reveal: fn(&str) -> Result<(), String>,
    /// Where the tables write byte units (D82).
    pub units: crate::units::ByteUnits,
}

/// The full path of the program behind the process row `target` stands for. `None` for a file
/// row, a row of no known process, a process that has ended or one Windows does not let this
/// app open. A process id can be reused, so a program whose file name is not the row's image is
/// dropped (D132).
pub fn process_image_path_of(target: &MenuTarget) -> Option<String> {
    let MenuTarget::Process(p) = target else {
        return None;
    };
    let path = image_path(diskwatch_core::known_pid(p.pid)?)?;
    file_name(&path)
        .eq_ignore_ascii_case(&p.image)
        .then_some(path)
}

/// `QueryFullProcessImageNameW` of process `pid`; `None` when it cannot be opened or queried.
fn image_path(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let mut buf = [0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: a query-limited open of a process by id; the handle is closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // SAFETY: `buf` is writable for `len` u16s; `len` is updated to the written length.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok();
    // SAFETY: `h` was opened above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(h);
    }
    let n = usize::try_from(len).unwrap_or(0).min(buf.len());
    (ok && n > 0).then(|| String::from_utf16_lossy(&buf[..n]))
}

/// Show `path` selected in Explorer: `explorer.exe` from the system folder, the validated path
/// as ONE argument, no shell. Only for an absolute local drive path.
pub fn reveal_in_explorer(path: &str) -> Result<(), String> {
    let arg = explorer_select_arg(path).ok_or_else(|| "not a path on a local drive".to_string())?;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let exe = std::path::Path::new(&root).join("explorer.exe");
    use std::os::windows::process::CommandExt;
    std::process::Command::new(exe)
        // raw: the quotes in `/select,"path"` are exactly the ones explorer.exe wants; the path
        // cannot hold a quote, so it cannot end the quoting early
        .raw_arg(arg)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// What the bar under the heading shows (D136).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Detail {
    /// No row is selected.
    Nothing,
    /// The full path of the selected file row.
    File(String),
    /// The program of the selected process row; `None` when it is not known.
    Program(Option<String>),
}

/// What the bar shows for `sel`. `program_of` finds the program path of a process row.
pub fn detail_of(
    sel: Option<&Selection>,
    program_of: impl FnOnce(&ProcId) -> Option<String>,
) -> Detail {
    match sel {
        None => Detail::Nothing,
        Some(Selection::File(f)) => Detail::File(f.path.to_string()),
        Some(Selection::Process(p)) => Detail::Program(program_of(p)),
    }
}

fn details_id() -> egui::Id {
    egui::Id::new("details-bar-on")
}

/// The app tells the panels once per frame whether the path bar is switched on. A context that
/// never said so shows no bar.
pub fn set_details_bar(ctx: &egui::Context, on: bool) {
    ctx.data_mut(|d| d.insert_temp(details_id(), on));
}

/// The program path of a process row, asked (`look`) once per selected row, not once per frame.
/// `cache` belongs to one disk: each keeps its own selection.
fn program_path(
    cache: &mut Option<(ProcId, Option<String>)>,
    p: &ProcId,
    look: impl FnOnce(&ProcId) -> Option<String>,
) -> Option<String> {
    if let Some((key, path)) = cache {
        if key == p {
            return path.clone();
        }
    }
    let path = look(p);
    *cache = Some((p.clone(), path.clone()));
    path
}

/// The bar under the heading of the tables (D136): the FULL path of the selected row, never cut
/// in the middle (a long one scrolls sideways), with "Copy" and "Open in Explorer". For a process
/// row it is the path of the program. One row of fixed height, so nothing moves when a row is
/// selected. Not drawn when the user switched it off.
pub fn details_bar(ui: &mut Ui, lang: Lang, st: &mut PanelState, env: &mut RowEnv<'_>) {
    if !ui
        .ctx()
        .data(|d| d.get_temp::<bool>(details_id()))
        .unwrap_or(false)
    {
        return;
    }
    let mut cache = st.rows.program.take();
    let detail = detail_of(st.rows.sel.as_ref(), |p| {
        program_path(&mut cache, p, |p| {
            process_image_path_of(&MenuTarget::Process(p.clone()))
        })
    });
    st.rows.program = cache;
    let (path, copy_text, open_text) = match &detail {
        Detail::File(p) => (Some(p.clone()), Text::RowCopyPath, Text::RowOpenFolder),
        Detail::Program(p) => (p.clone(), Text::RowCopyImagePath, Text::RowOpenImageFolder),
        Detail::Nothing => (None, Text::RowCopyPath, Text::RowOpenFolder),
    };
    let (mut copy, mut open) = (false, false);
    ui.horizontal(|ui| {
        ui.set_min_height(ui.spacing().interact_size.y);
        // left to right: the path takes what the two buttons leave and the buttons follow it
        let font = egui::TextStyle::Button.resolve(ui.style());
        let button_w = |ui: &Ui, text: Text| {
            ui.fonts(|f| {
                f.layout_no_wrap(
                    t(lang, text).to_string(),
                    font.clone(),
                    egui::Color32::WHITE,
                )
                .size()
                .x
            }) + ui.spacing().button_padding.x * 2.0
        };
        let buttons =
            button_w(ui, copy_text) + button_w(ui, open_text) + ui.spacing().item_spacing.x * 2.0;
        let room = (ui.available_width() - buttons).max(60.0);
        let local = path
            .as_deref()
            .is_some_and(|p| explorer_select_arg(p).is_some());
        egui::ScrollArea::horizontal()
            // one scroll position per path: a new row starts at its beginning
            .id_salt(("details-path", path.clone()))
            .max_width(room)
            .auto_shrink([false, true])
            .show(ui, |ui| match (&detail, &path) {
                (_, Some(p)) => {
                    ui.add(egui::Label::new(p.as_str()).wrap_mode(egui::TextWrapMode::Extend));
                }
                (Detail::Program(_), None) => {
                    ui.add(
                        egui::Label::new(secondary(ui, t(lang, Text::RowImageNoPath)))
                            .wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
                _ => {
                    ui.add(
                        egui::Label::new(secondary(ui, t(lang, Text::DetailsHint)))
                            .wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
            });
        copy = ui
            .add_enabled(path.is_some(), egui::Button::new(t(lang, copy_text)))
            .clicked();
        let mut b = ui.add_enabled(local, egui::Button::new(t(lang, open_text)));
        if path.is_some() && !local {
            b = b.on_disabled_hover_text(t(lang, Text::RowOpenNeedsDrive));
        }
        open = b.clicked();
    });
    if let Some(p) = path {
        if copy {
            ui.ctx().copy_text(p.clone());
        }
        if open && (env.reveal)(&p).is_err() {
            say(st, NoticeKind::OpenFailed);
        }
    }
}

/// One removable chip per hidden process, above the tables.
pub fn chips(ui: &mut Ui, lang: Lang, st: &mut PanelState) {
    if st.rows.hidden.is_empty() {
        return;
    }
    let mut show_again = None;
    ui.horizontal_wrapped(|ui| {
        for h in &st.rows.hidden {
            let chip = egui::Button::new(fill(t(lang, Text::RowHiddenChip), &[h]))
                .small()
                .corner_radius(10.0)
                .fill(ui.visuals().faint_bg_color);
            if ui
                .add(chip)
                .on_hover_text(t(lang, Text::RowHiddenTip))
                .clicked()
            {
                show_again = Some(h.clone());
            }
        }
    });
    if let Some(h) = show_again {
        st.rows.unhide(&h);
    }
}

/// The strip that says a filter came from an alert's "Show this process on Disk N", which
/// filter it is, and clears it on request (D61). It goes away when the user changes the filter.
pub fn applied_filter(ui: &mut Ui, lang: Lang, st: &mut PanelState) {
    let Some(f) = st.rows.show_filter.clone() else {
        return;
    };
    if st.filter != f {
        st.rows.show_filter = None;
        return;
    }
    let p = pal(ui);
    let mut clear = false;
    warn_strip(ui, p.warn_fill, |ui| {
        ui.label(RichText::new(fill(t(lang, Text::ShowFilterNote), &[&f])).color(p.warn_text));
        clear = crate::alerts::recovery_btn(ui, t(lang, Text::RowClearFilter)).clicked();
    });
    if clear {
        st.filter.clear();
        st.rows.show_filter = None;
    }
}

/// The warning-coloured strip of a message above the tables.
fn warn_strip(ui: &mut Ui, fill: egui::Color32, body: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(3.0)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal_wrapped(body);
        });
}

/// The short message of the last row action (it goes away by itself), with its button.
pub fn notice(ui: &mut Ui, lang: Lang, st: &mut PanelState) {
    if st
        .rows
        .notice
        .as_ref()
        .is_some_and(|n| now_ms() >= n.until_ms)
    {
        st.rows.notice = None;
    }
    let Some(n) = st.rows.notice.clone() else {
        return;
    };
    let (text, button) = match &n.kind {
        NoticeKind::NotActive => (Text::RowNotActive, None),
        NoticeKind::FilteredOut => (Text::RowFilteredOut, Some(Text::RowClearFilter)),
        NoticeKind::HiddenOut(_) => (Text::RowHiddenOut, Some(Text::RowShowIt)),
        NoticeKind::OpenFailed => (Text::RowOpenFailed, None),
    };
    let p = pal(ui);
    let mut pressed = false;
    warn_strip(ui, p.warn_fill, |ui| {
        ui.label(RichText::new(t(lang, text)).color(p.warn_text));
        if let Some(b) = button {
            pressed = ui.small_button(t(lang, b)).clicked();
        }
    });
    if pressed {
        match n.kind {
            // the notice offers it; the filter is never cleared by itself
            NoticeKind::FilteredOut => st.filter.clear(),
            NoticeKind::HiddenOut(image) => st.rows.unhide(&image),
            NoticeKind::NotActive | NoticeKind::OpenFailed => {}
        }
        st.rows.notice = None;
    }
}

fn say(st: &mut PanelState, kind: NoticeKind) {
    st.rows.notice = Some(Notice {
        kind,
        until_ms: now_ms().saturating_add(NOTICE_MS),
    });
}

/// "Go to process": select and scroll to the row of `pid` in the process table, or say why it
/// is not there. `tables` are ALL the rows of the disk, not the ones the filter leaves.
pub fn go_to(
    st: &mut PanelState,
    tables: Option<&DiskTables>,
    pid: u32,
    image: Option<&str>,
    pass: u64,
) {
    let all = tables.map_or(&[][..], |t| t.procs.as_slice());
    match goto_process(all, &st.filter, &st.rows.hidden, pid, image) {
        Goto::Found(id) => {
            let s = Selection::Process(id);
            st.rows.scroll_to = Some(s.clone());
            st.rows.reveal_procs = true;
            st.rows.select(s, pass);
        }
        Goto::NotActive => say(st, NoticeKind::NotActive),
        Goto::Filtered(id) => {
            st.rows.select(Selection::Process(id), pass);
            say(st, NoticeKind::FilteredOut);
        }
        Goto::Hidden(id) => {
            let image = id.image.to_string();
            st.rows.select(Selection::Process(id), pass);
            say(st, NoticeKind::HiddenOut(image));
        }
    }
}

/// What a menu entry does.
#[derive(Clone)]
enum Choice {
    FilterBy(String),
    Hide(String),
    Copy(String),
    Ignore(String),
    Reveal(String),
    GoTo,
}

/// One line of the menu.
struct Entry {
    label: String,
    /// The key that does the same without the menu (shown at the right).
    shortcut: Option<&'static str>,
    enabled: bool,
    tip: Option<String>,
    /// A line of help shown in the menu itself while the entry is the selected one (a mouse
    /// tooltip alone is out of reach of the keyboard).
    hint: Option<String>,
    choice: Choice,
    /// A separator line above it.
    rule_before: bool,
}

impl Entry {
    fn new(label: impl Into<String>, choice: Choice) -> Self {
        Self {
            label: label.into(),
            shortcut: None,
            enabled: true,
            tip: None,
            hint: None,
            choice,
            rule_before: false,
        }
    }

    fn key(mut self, shortcut: &'static str) -> Self {
        self.shortcut = Some(shortcut);
        self
    }

    fn tip(mut self, tip: String) -> Self {
        self.tip = Some(tip);
        self
    }

    fn hint(mut self, hint: String) -> Self {
        self.hint = Some(hint);
        self
    }

    fn rule(mut self) -> Self {
        self.rule_before = true;
        self
    }
}

/// `Hide all chrome.exe from both tables of this disk`: the real scope of the entry (D64).
pub fn hide_label(lang: Lang, image: &str) -> String {
    fill(t(lang, Text::RowHide), &[image])
}

/// "Copy PID"; none for a row of no known process.
fn copy_pid(lang: Lang, pid: u32) -> Option<Entry> {
    diskwatch_core::known_pid(pid)
        .map(|pid| Entry::new(t(lang, Text::RowCopyPid), Choice::Copy(pid.to_string())))
}

/// "Copy process path" and "Open process folder" (D132): the path is the tooltip and the help
/// line of the entry; without one both entries stay, disabled, and say why.
fn image_entries(lang: Lang, path: Option<&str>) -> [Entry; 2] {
    let copy = Entry::new(
        t(lang, Text::RowCopyImagePath),
        Choice::Copy(path.unwrap_or_default().to_string()),
    );
    let mut open = Entry::new(
        t(lang, Text::RowOpenImageFolder),
        Choice::Reveal(path.unwrap_or_default().to_string()),
    );
    match path {
        Some(p) => {
            open.enabled = explorer_select_arg(p).is_some();
            [
                copy.tip(p.to_string()).hint(p.to_string()),
                open.tip(p.to_string()),
            ]
        }
        None => {
            let why = t(lang, Text::RowImageNoPath).to_string();
            let mut copy = copy.tip(why.clone());
            copy.enabled = false;
            open.enabled = false;
            [copy, open.tip(why)]
        }
    }
}

/// The entries of the menu of `m`, in order.
fn entries(lang: Lang, m: &Menu) -> Vec<Entry> {
    let copy_row =
        Entry::new(t(lang, Text::CopyRow), Choice::Copy(m.row_text.clone())).key("Ctrl+C");
    let copy_table = Entry::new(t(lang, Text::CopyTable), Choice::Copy(m.table_text.clone()));
    let hide = |image: &str| {
        Entry::new(hide_label(lang, image), Choice::Hide(image.to_string()))
            .tip(fill(t(lang, Text::RowHideHint), &[image]))
    };
    // the same words and tooltip as the alert cards: every process with this image name, on
    // every disk (all the services of svchost.exe), until the session ends (D64)
    let ignore = |image: &str| {
        Entry::new(
            crate::alerts::ignore_label(lang, image),
            Choice::Ignore(image.to_string()),
        )
        .tip(crate::alerts::ignore_hint(lang, image))
        .hint(t(lang, Text::AlertIgnoreShort).to_string())
        .rule()
    };
    let mut v = Vec::new();
    match &m.target {
        MenuTarget::Process(p) => {
            v.push(Entry::new(
                t(lang, Text::RowFilterProcess),
                Choice::FilterBy(p.image.to_string()),
            ));
            v.push(hide(&p.image));
            v.push(
                Entry::new(
                    t(lang, Text::RowCopyName),
                    Choice::Copy(p.image.to_string()),
                )
                .rule(),
            );
            v.extend(copy_pid(lang, p.pid));
            v.extend(image_entries(lang, m.image_path.as_deref()));
            v.push(copy_row);
            v.push(copy_table);
            v.push(ignore(&p.image));
        }
        MenuTarget::File { file, process } => {
            v.push(Entry::new(
                t(lang, Text::RowFilterFile),
                Choice::FilterBy(file.path.to_string()),
            ));
            v.push(Entry::new(
                t(lang, Text::RowFilterProcess),
                Choice::FilterBy(process.clone()),
            ));
            v.push(hide(process));
            v.push(
                Entry::new(
                    t(lang, Text::RowCopyName),
                    Choice::Copy(file_name(&file.path).to_string()),
                )
                .rule(),
            );
            v.extend(copy_pid(lang, file.pid));
            v.push(Entry::new(
                t(lang, Text::RowCopyPath),
                Choice::Copy(file.path.to_string()),
            ));
            v.push(copy_row);
            v.push(copy_table);
            v.push(ignore(process));
            let local = explorer_select_arg(&file.path).is_some();
            let mut open = Entry::new(
                t(lang, Text::RowOpenFolder),
                Choice::Reveal(file.path.to_string()),
            );
            open.enabled = local;
            if !local {
                open.tip = Some(t(lang, Text::RowOpenNeedsDrive).to_string());
            }
            v.push(open);
            v.push(Entry::new(t(lang, Text::RowGoTo), Choice::GoTo).key("Ctrl+G"));
        }
    }
    v
}

/// Down (`1`) / Up (`-1`) among the entries that can be chosen, wrapping at the ends.
/// With the cursor nowhere, Down goes to the first and Up to the last. `None` when nothing is
/// enabled.
pub fn step_cursor(enabled: &[bool], cur: Option<usize>, delta: i32) -> Option<usize> {
    let n = enabled.len();
    if n == 0 || !enabled.iter().any(|e| *e) {
        return None;
    }
    let mut i = match cur {
        Some(c) if c < n => c,
        _ if delta > 0 => n - 1,
        _ => 0,
    };
    loop {
        i = if delta > 0 {
            (i + 1) % n
        } else {
            (i + n - 1) % n
        };
        if enabled[i] {
            return Some(i);
        }
    }
}

/// Side of the "(?)" button.
pub const HELP_SIZE: f32 = 20.0;

/// What the "(?)" of the tables says: the line about the bar, the tint and the row menu, then the
/// longer explanation with the keys.
pub fn help_text(lang: Lang) -> String {
    format!(
        "{}\n\n{}",
        t(lang, Text::RowHint),
        t(lang, Text::RowHintTip)
    )
}

/// The "(?)" beside the table heading (D96): the text is the tooltip and the accessible name; a
/// click, or Enter / Space while it has the keyboard focus, shows it in a popup.
pub fn help(ui: &mut Ui, lang: Lang) {
    let text = help_text(lang);
    let (rect, r) = ui.allocate_exact_size(egui::Vec2::splat(HELP_SIZE), egui::Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &text));
    let p = pal(ui);
    let look = ui.style().interact(&r);
    let (fill, color) = (look.weak_bg_fill, look.text_color());
    let radius = HELP_SIZE / 2.0 - 2.0;
    ui.painter().circle(
        rect.center(),
        radius,
        fill,
        egui::Stroke::new(1.0_f32, p.muted),
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "?",
        egui::FontId::proportional(12.0),
        color,
    );
    crate::settings_ui::focus_ring(ui, &p, &r, rect, HELP_SIZE / 2.0);
    let r = r.on_hover_text(&text);
    egui::Popup::menu(&r).show(|ui| {
        ui.set_max_width(380.0);
        ui.add(egui::Label::new(&text).wrap());
    });
}

/// The right-click menu (one per disk's panel), drawn at the pointer where the click happened
/// (or under the row, for Shift+F10). It acts on the row that was clicked, whatever the tables
/// have been sorted into since. Up / Down move among the entries, Enter chooses, Esc closes.
pub fn menu(
    ui: &Ui,
    lang: Lang,
    st: &mut PanelState,
    tables: Option<&DiskTables>,
    env: &mut RowEnv<'_>,
) {
    let Some(m) = st.rows.menu.clone() else {
        return;
    };
    let ctx = ui.ctx();
    let pass = ctx.cumulative_pass_nr();
    let list = entries(lang, &m);
    let enabled: Vec<bool> = list.iter().map(|e| e.enabled).collect();
    let mut cursor = m.cursor;
    let mut picked: Option<usize> = None;
    if pass != m.opened_pass {
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
            cursor = step_cursor(&enabled, cursor, 1);
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
            cursor = step_cursor(&enabled, cursor, -1);
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter)) {
            picked = cursor.filter(|c| enabled.get(*c).copied().unwrap_or(false));
        }
    }
    if cursor != m.cursor {
        if let Some(open) = st.rows.menu.as_mut() {
            open.cursor = cursor;
        }
    }
    let area = egui::Area::new(ui.id().with("row-menu"))
        .order(egui::Order::Foreground)
        .fixed_pos(m.pos)
        .constrain(true)
        .show(ctx, |ui| {
            egui::Frame::menu(ui.style()).show(ui, |ui| {
                ui.set_min_width(240.0);
                ui.set_max_width(420.0);
                ui.with_layout(egui::Layout::top_down_justified(egui::Align::LEFT), |ui| {
                    // the selected entry gets a frame; without padding it does not move
                    ui.spacing_mut().button_padding = egui::Vec2::ZERO;
                    for (i, e) in list.iter().enumerate() {
                        if e.rule_before {
                            ui.separator();
                        }
                        let mut b = egui::Button::new(e.label.as_str())
                            // since egui 0.32 an unframed button shows no selection (D90)
                            .frame(cursor == Some(i))
                            .selected(cursor == Some(i))
                            .min_size(egui::vec2(0.0, 26.0));
                        if cursor == Some(i) {
                            b = b.stroke(ui.visuals().selection.stroke);
                        }
                        if let Some(k) = e.shortcut {
                            b = b.shortcut_text(k);
                        }
                        let mut r = ui.add_enabled(e.enabled, b);
                        // the accessible name is the entry alone, without the shortcut (D90)
                        if e.shortcut.is_some() {
                            r.widget_info(|| {
                                egui::WidgetInfo::selected(
                                    egui::WidgetType::Button,
                                    e.enabled,
                                    cursor == Some(i),
                                    e.label.as_str(),
                                )
                            });
                        }
                        if let Some(tip) = &e.tip {
                            r = r.on_hover_text(tip).on_disabled_hover_text(tip);
                        }
                        if r.clicked() {
                            picked = Some(i);
                        }
                    }
                    ui.separator();
                    // the help of the selected entry, so the keyboard sees it too
                    if let Some(h) = cursor
                        .and_then(|c| list.get(c))
                        .and_then(|e| e.hint.as_ref())
                    {
                        ui.add(egui::Label::new(secondary(ui, h.as_str()).size(11.0)).wrap());
                    }
                    ui.add(
                        egui::Label::new(secondary(ui, t(lang, Text::RowMenuKeys)).size(11.0))
                            .wrap(),
                    );
                })
            });
        });
    let rect = area.response.rect;
    let outside = pass != m.opened_pass
        && ctx.input(|i| {
            i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| !rect.contains(p))
        });
    if outside {
        st.rows.menu = None;
    }
    let Some(choice) = picked.and_then(|i| list.get(i)).map(|e| e.choice.clone()) else {
        return;
    };
    st.rows.menu = None;
    match choice {
        Choice::FilterBy(text) => {
            st.filter = diskwatch_core::filter::quote_word(&text);
            st.rows.select(m.target.selection(), pass);
        }
        Choice::Hide(image) => st.rows.hide(&image),
        Choice::Copy(text) => ctx.copy_text(text),
        Choice::Ignore(image) => env.alert_actions.push(AlertAction::Ignore(image)),
        Choice::Reveal(path) => {
            if (env.reveal)(&path).is_err() {
                say(st, NoticeKind::OpenFailed);
            }
        }
        Choice::GoTo => {
            if let MenuTarget::File { file, process } = &m.target {
                go_to(st, tables, file.pid, Some(process), pass);
            }
        }
    }
}

/// The text of the selected row, from ALL the rows of the disk (it is copied even while the
/// filter hides the row).
fn selected_text(sel: &Selection, tables: Option<&DiskTables>) -> Option<String> {
    let tb = tables?;
    match sel {
        Selection::Process(p) => tb
            .procs
            .iter()
            .find(|r| r.pid == p.pid && *r.process == *p.image)
            .map(process_row_tsv),
        Selection::File(f) => tb
            .files
            .iter()
            .find(|r| r.pid == f.pid && *r.path == *f.path)
            .map(file_row_tsv),
    }
}

/// The process image of the file row `f` (from the rows, else from any process of that PID).
fn process_of(f: &FileId, tables: Option<&DiskTables>) -> Option<String> {
    let tb = tables?;
    tb.files
        .iter()
        .find(|r| r.pid == f.pid && *r.path == *f.path)
        .map(|r| r.process.to_string())
        .or_else(|| {
            tb.procs
                .iter()
                .find(|r| r.pid == f.pid)
                .map(|r| r.process.to_string())
        })
}

/// Up / Down, Ctrl+C, Ctrl+G, Shift+F10 and Esc for the panel last used. They stay out of the way
/// of the filter box (a text field that has the focus keeps every key; the Esc that clears the
/// filter does not also clear the selection) and of an open menu (Esc closes it first). The caller
/// does not run this while the Settings sheet is open, or while an egui popup (the "(?)", the menu
/// of the banner) is or was open in the frame: those keys, Esc first, are theirs.
pub fn handle_keys(
    ctx: &egui::Context,
    panels: &mut HashMap<u32, PanelState>,
    tables: &HashMap<u32, DiskTables>,
    only: Option<u32>,
    skip: &[u32],
) {
    // a focused splitter handle owns Up / Down (it resizes, D62)
    if ctx.wants_keyboard_input() || crate::section_resize::has_focus(ctx) {
        return;
    }
    let pass = ctx.cumulative_pass_nr();
    let owner = panels
        .iter()
        .filter(|(d, p)| only.is_none_or(|o| **d == o) && !skip.contains(d) && p.rows.touched > 0)
        .max_by_key(|(d, p)| (p.rows.touched, std::cmp::Reverse(**d)))
        .map(|(d, _)| *d);
    let Some(d) = owner else {
        return;
    };
    let Some(st) = panels.get_mut(&d) else {
        return;
    };
    // the rows the panel shows: the totals and "Active only" choose them (D73). Built only for
    // the keys that read them: it can copy every row of the disk
    let choice = st.view;
    // the Volume choice narrows the disk panel only; a row picked elsewhere is the whole disk's
    let volume = st.volume.clone().filter(|_| !st.rows.sel_whole);
    let view = || {
        tables.get(&d).map(|t| {
            let t = crate::app::volume_tables(t, volume.as_deref(), choice);
            crate::view_opts::view_tables(t, choice)
        })
    };
    // a selection moved by a key stays with the pane it was made in
    if st.rows.sel.is_some() {
        st.rows.drawing_whole = st.rows.sel_whole;
    }
    if ctx.input(|i| i.key_pressed(Key::Escape)) && st.rows.esc_pass != pass {
        if st.rows.menu.is_some() {
            st.rows.menu = None;
        } else {
            st.rows.sel = None;
        }
    }
    // a request for the menu that no frame could honour (the row never came into view) lapses
    if st
        .rows
        .open_menu
        .is_some_and(|p| pass > p.saturating_add(6))
    {
        st.rows.open_menu = None;
    }
    if st.rows.menu.is_some() {
        return;
    }
    if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
        st.rows.step(1, pass);
    }
    if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
        st.rows.step(-1, pass);
    }
    let Some(sel) = st.rows.sel.clone() else {
        return;
    };
    // Shift+F10: the menu of the selected row (scrolled into view first if it is not)
    if ctx.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::F10)) {
        let in_view = match &sel {
            Selection::Process(p) => st.rows.vis_procs.contains(p),
            Selection::File(f) => st.rows.vis_files.contains(f),
        };
        if !in_view {
            st.rows.scroll_to = Some(sel.clone());
        }
        st.rows.open_menu = Some(pass);
    }
    // the platform may deliver Ctrl+C as a Copy event or as the key
    let copy_asked = ctx.input(|i| {
        i.events.iter().any(|e| matches!(e, egui::Event::Copy))
            || i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Key { key: Key::C, pressed: true, modifiers, .. }
                        if modifiers.command || modifiers.ctrl
                )
            })
    });
    if copy_asked {
        if let Some(text) = selected_text(&sel, view().as_deref()) {
            ctx.input_mut(|i| {
                i.events.retain(|e| {
                    !matches!(e, egui::Event::Copy)
                        && !matches!(e, egui::Event::Key { key: Key::C, modifiers, .. }
                            if modifiers.command || modifiers.ctrl)
                });
            });
            ctx.copy_text(text);
        }
    }
    if let Selection::File(f) = &sel {
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::G)) {
            let shown = view();
            let tb = shown.as_deref();
            let image = process_of(f, tb);
            go_to(st, tb, f.pid, image.as_deref(), pass);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_bar_shows_the_full_path_of_the_selected_row() {
        let long = format!("C:\\{}\\file.bin", "folder\\".repeat(40));
        let file = Selection::File(FileId {
            path: long.as_str().into(),
            pid: 4,
        });
        assert_eq!(detail_of(None, |_| unreachable!()), Detail::Nothing);
        // a file row needs no lookup; the path is whole, never shortened
        assert_eq!(
            detail_of(Some(&file), |_| unreachable!()),
            Detail::File(long)
        );
        let p = ProcId {
            pid: 4,
            image: "a.exe".into(),
        };
        let proc_ = Selection::Process(p.clone());
        assert_eq!(
            detail_of(Some(&proc_), |id| {
                assert_eq!(*id, p);
                Some("C:\\x\\a.exe".into())
            }),
            Detail::Program(Some("C:\\x\\a.exe".into()))
        );
        assert_eq!(detail_of(Some(&proc_), |_| None), Detail::Program(None));
    }

    #[test]
    fn the_program_path_is_asked_once_per_selection_of_each_disk() {
        let id = |pid| ProcId {
            pid,
            image: "a.exe".into(),
        };
        let asked = std::cell::Cell::new(0);
        let look = |p: &ProcId| {
            asked.set(asked.get() + 1);
            Some(p.pid.to_string())
        };
        let (mut one, mut two) = (None, None);
        for _ in 0..3 {
            assert_eq!(program_path(&mut one, &id(1), look), Some("1".into()));
            assert_eq!(program_path(&mut two, &id(2), look), Some("2".into()));
        }
        assert_eq!(asked.get(), 2);
        assert_eq!(program_path(&mut one, &id(3), look), Some("3".into()));
        assert_eq!(asked.get(), 3);
    }

    #[test]
    fn the_cursor_steps_over_disabled_entries_and_wraps() {
        let e = [true, false, true, true];
        assert_eq!(
            step_cursor(&e, None, 1),
            Some(0),
            "Down from nowhere: the first"
        );
        assert_eq!(
            step_cursor(&e, None, -1),
            Some(3),
            "Up from nowhere: the last"
        );
        assert_eq!(
            step_cursor(&e, Some(0), 1),
            Some(2),
            "skips the disabled entry"
        );
        assert_eq!(step_cursor(&e, Some(2), -1), Some(0));
        assert_eq!(step_cursor(&e, Some(3), 1), Some(0), "wraps down");
        assert_eq!(step_cursor(&e, Some(0), -1), Some(3), "wraps up");
        assert_eq!(
            step_cursor(&e, Some(99), 1),
            Some(0),
            "a stale cursor starts over"
        );
    }

    #[test]
    fn a_menu_with_nothing_to_choose_has_no_cursor() {
        assert_eq!(step_cursor(&[], None, 1), None);
        assert_eq!(step_cursor(&[false, false], Some(0), 1), None);
    }

    #[test]
    fn the_process_path_entries_use_the_path_or_say_why_not() {
        let path = r"C:\Program Files\App\app.exe";
        let [copy, open] = image_entries(Lang::En, Some(path));
        assert!(copy.enabled && open.enabled);
        assert!(matches!(copy.choice, Choice::Copy(ref t) if t == path));
        assert!(matches!(open.choice, Choice::Reveal(ref t) if t == path));
        assert_eq!(copy.tip.as_deref(), Some(path), "the path is the tooltip");
        let [copy, open] = image_entries(Lang::En, None);
        assert!(!copy.enabled && !open.enabled);
        assert!(copy.tip.is_some() && open.tip.is_some());
        let [_, open] = image_entries(Lang::En, Some(r"\\server\share\a.exe"));
        assert!(!open.enabled, "Explorer gets only a path on a local drive");
    }

    #[test]
    fn a_file_row_has_no_process_path() {
        let target = MenuTarget::Process(crate::row_select::ProcId {
            pid: diskwatch_core::NO_PID,
            image: "a.exe".into(),
        });
        assert_eq!(process_image_path_of(&target), None);
    }

    #[test]
    fn copy_pid_is_offered_only_for_a_known_process() {
        assert!(copy_pid(Lang::En, diskwatch_core::NO_PID).is_none());
        let entry = copy_pid(Lang::En, 12).unwrap();
        assert!(matches!(entry.choice, Choice::Copy(ref t) if t == "12"));
    }
}
