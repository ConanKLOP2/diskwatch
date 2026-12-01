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
    NoticeKind, Selection, NOTICE_MS,
};
use crate::source::DiskTables;
use crate::states::fill;
use crate::theme::pal;
use eframe::egui::{self, Key, Modifiers, RichText, Ui};
use std::collections::HashMap;

/// What the menu needs from outside the panel: the alert list (for "Ignore alerts") and the
/// hook that shows a path in Explorer (so the checks never launch one).
pub struct RowEnv<'a> {
    pub alert_actions: &'a mut Vec<AlertAction>,
    pub reveal: fn(&str) -> Result<(), String>,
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
    egui::Frame::new()
        .fill(p.warn_fill)
        .corner_radius(3.0)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(fill(t(lang, Text::ShowFilterNote), &[&f])).color(p.warn_text),
                );
                clear = crate::alerts::recovery_btn(ui, t(lang, Text::RowClearFilter)).clicked();
            });
        });
    if clear {
        st.filter.clear();
        st.rows.show_filter = None;
    }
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
    egui::Frame::new()
        .fill(p.warn_fill)
        .corner_radius(3.0)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(t(lang, text)).color(p.warn_text));
                if let Some(b) = button {
                    pressed = ui.small_button(t(lang, b)).clicked();
                }
            });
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
            let image = id.image.clone();
            st.rows.select(Selection::Process(id), pass);
            say(st, NoticeKind::HiddenOut(image));
        }
    }
}

/// What a menu entry does.
enum Choice {
    FilterBy(String),
    Hide(String),
    Copy(String),
    Ignore(String),
    Reveal(String),
    GoTo,
}

/// The right-click menu (one per disk's panel), drawn at the pointer where the click happened.
/// It acts on the row that was clicked, whatever the tables have been sorted into since.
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
    let mut chosen: Option<Choice> = None;
    let area = egui::Area::new(ui.id().with("row-menu"))
        .order(egui::Order::Foreground)
        .fixed_pos(m.pos)
        .constrain(true)
        .show(ctx, |ui| {
            egui::Frame::menu(ui.style()).show(ui, |ui| {
                ui.set_min_width(220.0);
                ui.with_layout(egui::Layout::top_down_justified(egui::Align::LEFT), |ui| {
                    menu_items(ui, lang, &m, &mut chosen)
                });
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
    let Some(choice) = chosen else {
        return;
    };
    st.rows.menu = None;
    match choice {
        Choice::FilterBy(text) => {
            st.filter = text;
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

fn menu_items(ui: &mut Ui, lang: Lang, m: &Menu, chosen: &mut Option<Choice>) {
    let mut item = |ui: &mut Ui, text: Text, enabled: bool, tip: Option<&str>, c: Choice| {
        let mut r = ui.add_enabled(enabled, egui::Button::new(t(lang, text)).frame(false));
        if let Some(tip) = tip {
            r = r.on_hover_text(tip).on_disabled_hover_text(tip);
        }
        if r.clicked() {
            *chosen = Some(c);
        }
    };
    match &m.target {
        MenuTarget::Process(p) => {
            item(
                ui,
                Text::RowFilterProcess,
                true,
                None,
                Choice::FilterBy(p.image.clone()),
            );
            item(ui, Text::RowHide, true, None, Choice::Hide(p.image.clone()));
            ui.separator();
            item(
                ui,
                Text::RowCopyName,
                true,
                None,
                Choice::Copy(p.image.clone()),
            );
            item(
                ui,
                Text::RowCopyPid,
                true,
                None,
                Choice::Copy(p.pid.to_string()),
            );
            item(
                ui,
                Text::CopyRow,
                true,
                None,
                Choice::Copy(m.row_text.clone()),
            );
            item(
                ui,
                Text::CopyTable,
                true,
                None,
                Choice::Copy(m.table_text.clone()),
            );
            ui.separator();
            let hint = fill(t(lang, Text::AlertIgnoreHint), &[&p.image]);
            item(
                ui,
                Text::RowIgnore,
                true,
                Some(&hint),
                Choice::Ignore(p.image.clone()),
            );
        }
        MenuTarget::File { file, process } => {
            item(
                ui,
                Text::RowFilterFile,
                true,
                None,
                Choice::FilterBy(file.path.clone()),
            );
            item(
                ui,
                Text::RowFilterProcess,
                true,
                None,
                Choice::FilterBy(process.clone()),
            );
            item(ui, Text::RowHide, true, None, Choice::Hide(process.clone()));
            ui.separator();
            item(
                ui,
                Text::RowCopyName,
                true,
                None,
                Choice::Copy(file_name(&file.path).to_string()),
            );
            item(
                ui,
                Text::RowCopyPid,
                true,
                None,
                Choice::Copy(file.pid.to_string()),
            );
            item(
                ui,
                Text::RowCopyPath,
                true,
                None,
                Choice::Copy(file.path.clone()),
            );
            item(
                ui,
                Text::CopyRow,
                true,
                None,
                Choice::Copy(m.row_text.clone()),
            );
            item(
                ui,
                Text::CopyTable,
                true,
                None,
                Choice::Copy(m.table_text.clone()),
            );
            ui.separator();
            let hint = fill(t(lang, Text::AlertIgnoreHint), &[process]);
            item(
                ui,
                Text::RowIgnore,
                true,
                Some(&hint),
                Choice::Ignore(process.clone()),
            );
            let local = explorer_select_arg(&file.path).is_some();
            item(
                ui,
                Text::RowOpenFolder,
                local,
                (!local).then(|| t(lang, Text::RowOpenNeedsDrive)),
                Choice::Reveal(file.path.clone()),
            );
            item(ui, Text::RowGoTo, true, None, Choice::GoTo);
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

/// Up / Down, Ctrl+C, Ctrl+G and Esc for the panel last used. They stay out of the way of the
/// filter box (a text field that has the focus keeps every key; the Esc that clears the filter
/// does not also clear the selection), of an open menu (Esc closes it first) and of the
/// Settings sheet (the caller skips this while it is open).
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
    let tb = tables.get(&d);
    if ctx.input(|i| i.key_pressed(Key::Escape)) && st.rows.esc_pass != pass {
        if st.rows.menu.is_some() {
            st.rows.menu = None;
        } else {
            st.rows.sel = None;
        }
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
        if let Some(text) = selected_text(&sel, tb) {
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
            let image = process_of(f, tb);
            go_to(st, tb, f.pid, image.as_deref(), pass);
        }
    }
}
