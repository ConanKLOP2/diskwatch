//! The egui application: Resource Monitor style panels, one per disk.

use crate::elevate::relaunch_as_admin;
use crate::i18n::{t, Lang, Text};
use crate::model::{
    filter_files, filter_processes, graph_points, nice_max, sort_files, sort_processes, FileCol,
    ProcCol, Sort,
};
use crate::source::{pick, DiskInfo, DiskTables, EtwState, Snapshot, Source, HISTORY_SECS};
use diskwatch::render::human_bytes;
use eframe::egui::{
    self, Align, Color32, Layout, RichText, ScrollArea, Sense, Shape, Stroke, Ui, ViewportBuilder,
    ViewportId,
};
use egui_extras::{Column, TableBuilder};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

const READ_COLOR: Color32 = Color32::from_rgb(60, 200, 90);
const WRITE_COLOR: Color32 = Color32::from_rgb(70, 150, 255);
const WINDOWS: [u64; 4] = [5, 10, 30, 60];

/// Use Segoe UI when present: egui's built-in font lacks some Vietnamese letters.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    // Latin/Vietnamese first, then CJK fallbacks (only the files that exist are used).
    let candidates = [
        ("segoe", r"C:\Windows\Fonts\segoeui.ttf"),
        ("cjk-sc", r"C:\Windows\Fonts\msyh.ttc"),
        ("cjk-jp", r"C:\Windows\Fonts\YuGothM.ttc"),
        ("cjk-jp2", r"C:\Windows\Fonts\meiryo.ttc"),
    ];
    let mut order = 0;
    for (name, path) in candidates {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        fonts
            .font_data
            .insert(name.into(), egui::FontData::from_owned(bytes).into());
        if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            list.insert(order, name.into());
            order += 1;
        }
    }
    ctx.set_fonts(fonts);
}

/// How several disks are arranged in the main window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arrange {
    Columns,
    Rows,
    Grid,
}

/// `(columns, rows)` for `n` panels.
pub fn grid_dims(layout: Arrange, n: usize) -> (usize, usize) {
    let n = n.max(1);
    match layout {
        Arrange::Columns => (n, 1),
        Arrange::Rows => (1, n),
        Arrange::Grid => {
            let cols = (1..=n).find(|c| c * c >= n).unwrap_or(1);
            (cols, n.div_ceil(cols))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Tabs,
    SideBySide,
    /// Resource Monitor layout: tables stacked on the left, one graph per disk on the right.
    Monitor,
}

/// Per-disk UI state: every panel (main window or its own window) has its own filter and sort.
struct PanelState {
    proc_sort: Sort<ProcCol>,
    file_sort: Sort<FileCol>,
    filter: String,
    show_graph: bool,
}

impl Default for PanelState {
    fn default() -> Self {
        Self {
            proc_sort: Sort {
                col: ProcCol::Total,
                desc: true,
            },
            file_sort: Sort {
                col: FileCol::Total,
                desc: true,
            },
            filter: String::new(),
            show_graph: true,
        }
    }
}

pub struct App {
    source: Source,
    snap: Snapshot,
    view: View,
    selected: Option<u32>,
    window: u64,
    panels: HashMap<u32, PanelState>,
    /// Disks shown in their own window.
    detached: Vec<u32>,
    lang: Lang,
    layout: Arrange,
    hidden: HashSet<u32>,
}

impl App {
    pub fn new(
        demo: bool,
        side_by_side: bool,
        monitor: bool,
        detached: Vec<u32>,
        lang: Lang,
    ) -> Self {
        let source = Source::new(demo);
        let window = 5;
        let snap = source.snapshot(window);
        Self {
            source,
            snap,
            view: if monitor {
                View::Monitor
            } else if side_by_side {
                View::SideBySide
            } else {
                View::Tabs
            },
            selected: None,
            window,
            panels: HashMap::new(),
            detached,
            lang,
            layout: Arrange::Columns,
            hidden: HashSet::new(),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.snap = self.source.snapshot(self.window);
        self.selected = pick(self.selected, &self.snap.disks);
        ctx.request_repaint_after(Duration::from_millis(500));

        egui::TopBottomPanel::top("top").show(ctx, |ui| self.top_bar(ui, ctx));
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(&self.snap.stats);
                if let Some(e) = self.source.pdh_error() {
                    ui.colored_label(Color32::LIGHT_RED, format!("PDH: {e}"));
                }
            });
        });
        if self.view == View::Monitor {
            egui::SidePanel::right("graphs")
                .resizable(true)
                .default_width(360.0)
                .show(ctx, |ui| self.graph_column(ui));
        }
        egui::CentralPanel::default().show(ctx, |ui| self.central(ui));

        // Extra windows: one per detached disk.
        let mut closed = Vec::new();
        let detached = self.detached.clone();
        for d in detached {
            let Some(disk) = self.snap.disks.iter().find(|x| x.disk == d).cloned() else {
                continue;
            };
            let snap = &self.snap;
            let panels = &mut self.panels;
            let window = self.window;
            let lang = self.lang;
            let title = format!("diskwatch - Disk {} {}", disk.disk, disk.label);
            ctx.show_viewport_immediate(
                ViewportId::from_hash_of(("disk-window", d)),
                ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([760.0, 640.0]),
                |ctx, _class| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let st = panels.entry(d).or_default();
                        st.show_graph = true;
                        disk_panel(
                            ui,
                            lang,
                            &disk,
                            snap.tables.get(&d),
                            st,
                            window,
                            &snap.etw,
                            false,
                        );
                    });
                    if ctx.input(|i| i.viewport().close_requested()) {
                        closed.push(d);
                    }
                },
            );
        }
        self.detached.retain(|d| !closed.contains(d));
    }
}

impl App {
    fn top_bar(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.view, View::Tabs, t(self.lang, Text::ModeTabs));
            ui.selectable_value(
                &mut self.view,
                View::SideBySide,
                t(self.lang, Text::ModeSide),
            );
            ui.selectable_value(
                &mut self.view,
                View::Monitor,
                t(self.lang, Text::ModeMonitor),
            );
            ui.separator();
            ui.label(t(self.lang, Text::AvgWindow));
            for w in WINDOWS {
                ui.selectable_value(
                    &mut self.window,
                    w,
                    format!("{w}{}", t(self.lang, Text::Seconds)),
                );
            }
            ui.separator();
            egui::ComboBox::from_id_salt("lang")
                .selected_text(self.lang.name())
                .show_ui(ui, |ui| {
                    for l in Lang::ALL {
                        ui.selectable_value(&mut self.lang, l, l.name());
                    }
                })
                .response
                .on_hover_text(t(self.lang, Text::Language));
            ui.separator();
            match &self.snap.etw {
                EtwState::Running => {
                    ui.colored_label(READ_COLOR, t(self.lang, Text::EtwRunning));
                }
                EtwState::Demo => {
                    ui.colored_label(Color32::YELLOW, t(self.lang, Text::Demo));
                }
                EtwState::NeedsAdmin => {
                    ui.colored_label(
                        Color32::from_rgb(230, 160, 40),
                        t(self.lang, Text::NeedsAdmin),
                    );
                    if ui.button(t(self.lang, Text::RestartAdmin)).clicked() && relaunch_as_admin()
                    {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                EtwState::Failed(e) => {
                    ui.colored_label(
                        Color32::LIGHT_RED,
                        format!("{}: {e}", t(self.lang, Text::EtwError)),
                    );
                }
            }
        });
    }

    fn central(&mut self, ui: &mut Ui) {
        if self.snap.disks.is_empty() {
            ui.label(t(self.lang, Text::Waiting));
            return;
        }
        self.storage_table(ui);
        ui.separator();
        match self.view {
            View::Tabs | View::Monitor => self.tabs_view(ui),
            View::SideBySide => self.side_by_side(ui),
        }
    }

    /// Right column of the Resource Monitor layout: one graph per disk; clicking selects it.
    fn graph_column(&mut self, ui: &mut Ui) {
        let disks = self.snap.disks.clone();
        let lang = self.lang;
        ScrollArea::vertical().show(ui, |ui| {
            for d in &disks {
                let selected = self.selected == Some(d.disk);
                if ui
                    .selectable_label(selected, format!("Disk {}  {}", d.disk, d.label))
                    .clicked()
                {
                    self.selected = Some(d.disk);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        READ_COLOR,
                        format!("{} {}", t(lang, Text::ColRead), rate(d.read_bps)),
                    );
                    ui.colored_label(
                        WRITE_COLOR,
                        format!("{} {}", t(lang, Text::ColWrite), rate(d.write_bps)),
                    );
                });
                graph(ui, lang, d, 110.0);
                ui.add_space(8.0);
            }
        });
    }

    fn storage_table(&mut self, ui: &mut Ui) {
        let disks = self.snap.disks.clone();
        let lang = self.lang;
        ui.push_id("storage", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .column(Column::auto().at_least(70.0))
                .column(Column::auto().at_least(90.0))
                .column(Column::auto().at_least(100.0))
                .column(Column::auto().at_least(100.0))
                .column(Column::auto().at_least(80.0))
                .column(Column::auto().at_least(90.0))
                .column(Column::remainder())
                .max_scroll_height(120.0)
                .header(20.0, |mut h| {
                    for t in [
                        t(lang, Text::ColDisk),
                        t(lang, Text::ColVolumes),
                        t(lang, Text::ColRead),
                        t(lang, Text::ColWrite),
                        t(lang, Text::ColQueue),
                        t(lang, Text::ColResponse),
                        "",
                    ] {
                        h.col(|ui| {
                            ui.label(RichText::new(t).strong());
                        });
                    }
                })
                .body(|mut body| {
                    for d in &disks {
                        body.row(20.0, |mut row| {
                            row.col(|ui| {
                                if ui
                                    .selectable_label(
                                        self.selected == Some(d.disk),
                                        format!("Disk {}", d.disk),
                                    )
                                    .clicked()
                                {
                                    self.selected = Some(d.disk);
                                    self.view = View::Tabs;
                                }
                            });
                            row.col(|ui| {
                                ui.label(&d.label);
                            });
                            row.col(|ui| {
                                ui.colored_label(READ_COLOR, rate(d.read_bps));
                            });
                            row.col(|ui| {
                                ui.colored_label(WRITE_COLOR, rate(d.write_bps));
                            });
                            row.col(|ui| {
                                ui.label(format!("{:.2}", d.queue));
                            });
                            row.col(|ui| {
                                ui.label(format!("{:.1} ms", d.latency_ms));
                            });
                            row.col(|ui| {
                                if ui.small_button(t(lang, Text::OpenWindow)).clicked()
                                    && !self.detached.contains(&d.disk)
                                {
                                    self.detached.push(d.disk);
                                }
                            });
                        });
                    }
                });
        });
    }

    fn tabs_view(&mut self, ui: &mut Ui) {
        let disks = self.snap.disks.clone();
        let monitor = self.view == View::Monitor;
        ui.horizontal(|ui| {
            for d in disks.iter().filter(|_| !monitor) {
                if ui
                    .selectable_label(
                        self.selected == Some(d.disk),
                        format!("Disk {} {}", d.disk, d.label),
                    )
                    .clicked()
                {
                    self.selected = Some(d.disk);
                }
            }
        });
        let Some(sel) = self.selected else { return };
        let Some(disk) = disks.iter().find(|d| d.disk == sel) else {
            return;
        };
        let st = self.panels.entry(sel).or_default();
        st.show_graph = !monitor;
        if disk_panel(
            ui,
            self.lang,
            disk,
            self.snap.tables.get(&sel),
            st,
            self.window,
            &self.snap.etw,
            true,
        ) && !self.detached.contains(&sel)
        {
            self.detached.push(sel);
        }
    }

    fn side_by_side(&mut self, ui: &mut Ui) {
        let disks = self.snap.disks.clone();
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.label(t(lang, Text::ShowDisks));
            for d in &disks {
                let mut on = !self.hidden.contains(&d.disk);
                if ui
                    .checkbox(&mut on, format!("Disk {} {}", d.disk, d.label))
                    .changed()
                {
                    if on {
                        self.hidden.remove(&d.disk);
                    } else {
                        self.hidden.insert(d.disk);
                    }
                }
            }
            ui.separator();
            ui.selectable_value(
                &mut self.layout,
                Arrange::Columns,
                t(lang, Text::LayoutColumns),
            );
            ui.selectable_value(&mut self.layout, Arrange::Rows, t(lang, Text::LayoutRows));
            ui.selectable_value(&mut self.layout, Arrange::Grid, t(lang, Text::LayoutGrid));
        });
        let visible: Vec<&DiskInfo> = disks
            .iter()
            .filter(|d| !self.hidden.contains(&d.disk))
            .collect();
        if visible.is_empty() {
            return;
        }
        let (cols, rows) = grid_dims(self.layout, visible.len());
        let spacing = 6.0;
        let avail = ui.available_size();
        // Share the window equally; never smaller than a readable minimum (then it scrolls).
        let cell_w = ((avail.x - spacing * cols as f32) / cols as f32).max(360.0);
        let cell_h = ((avail.y - spacing * rows as f32) / rows as f32).max(260.0);
        ScrollArea::both()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for r in 0..rows {
                    ui.horizontal_top(|ui| {
                        for c in 0..cols {
                            let Some(d) = visible.get(r * cols + c) else {
                                continue;
                            };
                            ui.allocate_ui_with_layout(
                                egui::vec2(cell_w, cell_h),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_min_size(egui::vec2(cell_w, cell_h));
                                    egui::Frame::group(ui.style()).show(ui, |ui| {
                                        ui.set_width(cell_w - 18.0);
                                        ScrollArea::vertical()
                                            .id_salt(("cell", d.disk))
                                            .max_height(cell_h - 24.0)
                                            .show(ui, |ui| {
                                                let st = self.panels.entry(d.disk).or_default();
                                                st.show_graph = true;
                                                if disk_panel(
                                                    ui,
                                                    lang,
                                                    d,
                                                    self.snap.tables.get(&d.disk),
                                                    st,
                                                    self.window,
                                                    &self.snap.etw,
                                                    true,
                                                ) && !self.detached.contains(&d.disk)
                                                {
                                                    self.detached.push(d.disk);
                                                }
                                            });
                                    });
                                },
                            );
                        }
                    });
                }
            });
    }
}

fn rate(v: f64) -> String {
    format!("{}/s", human_bytes(v))
}

/// One disk: header, graph, filter and the process and file tables. Returns true when the user
/// asks for a window of its own.
#[allow(clippy::too_many_arguments)]
fn disk_panel(
    ui: &mut Ui,
    lang: Lang,
    disk: &DiskInfo,
    tables: Option<&DiskTables>,
    st: &mut PanelState,
    window: u64,
    etw: &EtwState,
    can_detach: bool,
) -> bool {
    let mut detach = false;
    ui.push_id(("disk-panel", disk.disk), |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.heading(format!("Disk {}  {}", disk.disk, disk.label));
            if can_detach && ui.button(t(lang, Text::OpenWindow)).clicked() {
                detach = true;
            }
        });
        ui.horizontal(|ui| {
            ui.colored_label(
                READ_COLOR,
                format!("{} {}", t(lang, Text::ColRead), rate(disk.read_bps)),
            );
            ui.colored_label(
                WRITE_COLOR,
                format!("{} {}", t(lang, Text::ColWrite), rate(disk.write_bps)),
            );
            ui.label(format!("{} {:.2}", t(lang, Text::ColQueue), disk.queue));
            ui.label(format!(
                "{} {:.1} ms",
                t(lang, Text::ColResponse),
                disk.latency_ms
            ));
        });
        if st.show_graph {
            graph(ui, lang, disk, 90.0);
        }
        ui.horizontal(|ui| {
            ui.label(t(lang, Text::Filter));
            ui.add(
                egui::TextEdit::singleline(&mut st.filter)
                    .hint_text(t(lang, Text::FilterHint))
                    .desired_width(180.0),
            );
            if ui.small_button(t(lang, Text::Clear)).clicked() {
                st.filter.clear();
            }
        });

        let Some(tb) = tables else {
            if matches!(etw, EtwState::NeedsAdmin) {
                ui.label(t(lang, Text::NeedsAdminPanel));
            }
            return;
        };
        let w = window.max(1) as f64;
        let mut procs = filter_processes(&tb.procs, &st.filter);
        sort_processes(&mut procs, st.proc_sort);
        let mut files = filter_files(&tb.files, &st.filter);
        sort_files(&mut files, st.file_sort);

        egui::CollapsingHeader::new(format!(
            "{} ({})",
            t(lang, Text::ProcessesHeader),
            procs.len()
        ))
        .id_salt("procs")
        .default_open(true)
        .show(ui, |ui| {
            process_table(ui, lang, &procs, &mut st.proc_sort, w)
        });
        egui::CollapsingHeader::new(format!("{} ({})", t(lang, Text::FilesHeader), files.len()))
            .id_salt("files")
            .default_open(true)
            .show(ui, |ui| file_table(ui, lang, &files, &mut st.file_sort, w));
    });
    detach
}

fn header_cell<C: Copy + PartialEq>(
    ui: &mut Ui,
    label: &str,
    col: C,
    sort: &mut Sort<C>,
    text_column: bool,
) {
    let arrow = if sort.col == col {
        if sort.desc {
            " ▼"
        } else {
            " ▲"
        }
    } else {
        ""
    };
    if ui
        .add(egui::Button::new(RichText::new(format!("{label}{arrow}")).strong()).frame(false))
        .clicked()
    {
        sort.click(col, text_column);
    }
}

/// Below this width the tables drop the Total and IOPS columns so a panel stays readable.
const COMPACT_BELOW: f32 = 560.0;
const GAP: f32 = 8.0;

fn process_table(
    ui: &mut Ui,
    lang: Lang,
    rows: &[diskwatch_core::aggregate::ProcessRow],
    sort: &mut Sort<ProcCol>,
    w: f64,
) {
    let compact = ui.available_width() < COMPACT_BELOW;
    // PID + read + write, and Total + IOPS when there is room.
    let fixed = if compact {
        42.0 + 76.0 * 2.0 + GAP * 3.0
    } else {
        46.0 * 2.0 + 80.0 * 3.0 + GAP * 5.0
    };
    let name_w = (ui.available_width() - fixed).max(70.0);
    ui.push_id("proc-table", |ui| {
        let mut tb = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .max_scroll_height(170.0)
            .column(Column::exact(name_w).clip(true))
            .column(Column::exact(if compact { 42.0 } else { 46.0 }))
            .column(Column::exact(if compact { 76.0 } else { 80.0 }))
            .column(Column::exact(if compact { 76.0 } else { 80.0 }));
        if !compact {
            tb = tb.column(Column::exact(80.0)).column(Column::exact(46.0));
        }
        tb.header(20.0, |mut h| {
            h.col(|ui| header_cell(ui, t(lang, Text::ColName), ProcCol::Image, sort, true));
            h.col(|ui| header_cell(ui, "PID", ProcCol::Pid, sort, false));
            h.col(|ui| header_cell(ui, t(lang, Text::ColRead), ProcCol::Read, sort, false));
            h.col(|ui| header_cell(ui, t(lang, Text::ColWrite), ProcCol::Write, sort, false));
            if !compact {
                h.col(|ui| header_cell(ui, t(lang, Text::ColTotal), ProcCol::Total, sort, false));
                h.col(|ui| header_cell(ui, "IOPS", ProcCol::Iops, sort, false));
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                row.col(|ui| {
                    ui.label(&*r.process);
                });
                row.col(|ui| {
                    ui.label(r.pid.to_string());
                });
                row.col(|ui| {
                    ui.label(rate(r.counters.read_bytes as f64 / w));
                });
                row.col(|ui| {
                    ui.label(rate(r.counters.write_bytes as f64 / w));
                });
                if !compact {
                    row.col(|ui| {
                        ui.label(rate(r.counters.bytes() as f64 / w));
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1}", r.counters.ops() as f64 / w));
                    });
                }
            });
        });
    });
}

fn file_table(
    ui: &mut Ui,
    lang: Lang,
    rows: &[diskwatch_core::aggregate::FileRow],
    sort: &mut Sort<FileCol>,
    w: f64,
) {
    let compact = ui.available_width() < COMPACT_BELOW;
    let height = (ui.available_height() - 10.0).clamp(140.0, 420.0);
    let proc_w = if compact { 84.0_f32 } else { 100.0 };
    // PID + read + write (+ total + IOPS) and the process column.
    let fixed = if compact {
        42.0 + 76.0 * 2.0 + GAP * 4.0
    } else {
        46.0 * 2.0 + 80.0 * 3.0 + GAP * 6.0
    } + proc_w;
    let path_w = (ui.available_width() - fixed).max(70.0);
    ui.push_id("file-table", |ui| {
        let mut tb = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .max_scroll_height(height)
            .column(Column::exact(path_w).clip(true))
            .column(Column::exact(proc_w).clip(true))
            .column(Column::exact(if compact { 42.0 } else { 46.0 }))
            .column(Column::exact(if compact { 76.0 } else { 80.0 }))
            .column(Column::exact(if compact { 76.0 } else { 80.0 }));
        if !compact {
            tb = tb.column(Column::exact(80.0)).column(Column::exact(46.0));
        }
        tb.header(20.0, |mut h| {
            h.col(|ui| header_cell(ui, t(lang, Text::ColFile), FileCol::File, sort, true));
            h.col(|ui| header_cell(ui, t(lang, Text::ColProcess), FileCol::Process, sort, true));
            h.col(|ui| header_cell(ui, "PID", FileCol::Pid, sort, false));
            h.col(|ui| header_cell(ui, t(lang, Text::ColRead), FileCol::Read, sort, false));
            h.col(|ui| header_cell(ui, t(lang, Text::ColWrite), FileCol::Write, sort, false));
            if !compact {
                h.col(|ui| header_cell(ui, t(lang, Text::ColTotal), FileCol::Total, sort, false));
                h.col(|ui| header_cell(ui, "IOPS", FileCol::Iops, sort, false));
            }
        })
        .body(|body| {
            body.rows(18.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                row.col(|ui| {
                    ui.label(&*r.path).on_hover_text(&*r.path);
                });
                row.col(|ui| {
                    ui.label(&*r.process);
                });
                row.col(|ui| {
                    ui.label(r.pid.to_string());
                });
                row.col(|ui| {
                    ui.label(rate(r.counters.read_bytes as f64 / w));
                });
                row.col(|ui| {
                    ui.label(rate(r.counters.write_bytes as f64 / w));
                });
                if !compact {
                    row.col(|ui| {
                        ui.label(rate(r.counters.bytes() as f64 / w));
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1}", r.counters.ops() as f64 / w));
                    });
                }
            });
        });
    });
}

/// Resource Monitor style graph: dark background, green read and blue write, newest on the right.
fn graph(ui: &mut Ui, lang: Lang, disk: &DiskInfo, height: f32) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), height), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 2.0, Color32::from_rgb(18, 22, 26));
    for i in 1..4 {
        let y = rect.top() + rect.height() * i as f32 / 4.0;
        p.line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            Stroke::new(1.0_f32, Color32::from_rgb(45, 52, 58)),
        );
    }
    let reads: Vec<f64> = disk.history.iter().map(|h| h.0).collect();
    let writes: Vec<f64> = disk.history.iter().map(|h| h.1).collect();
    let data_max = reads
        .iter()
        .chain(writes.iter())
        .copied()
        .fold(0.0, f64::max);
    let max = nice_max(data_max, 1_000_000.0);
    for (vals, color) in [(&reads, READ_COLOR), (&writes, WRITE_COLOR)] {
        let pts: Vec<egui::Pos2> = graph_points(vals, HISTORY_SECS, max)
            .into_iter()
            .map(|(x, y)| {
                egui::pos2(
                    rect.left() + x * rect.width(),
                    rect.bottom() - y * rect.height(),
                )
            })
            .collect();
        if pts.len() >= 2 {
            p.add(Shape::line(pts, Stroke::new(1.5_f32, color)));
        }
    }
    p.text(
        rect.left_top() + egui::vec2(4.0, 2.0),
        egui::Align2::LEFT_TOP,
        format!("{}/s", human_bytes(max)),
        egui::FontId::proportional(11.0),
        Color32::from_gray(170),
    );
    p.text(
        rect.right_bottom() - egui::vec2(4.0, 2.0),
        egui::Align2::RIGHT_BOTTOM,
        format!("{HISTORY_SECS} {}", t(lang, Text::Seconds)),
        egui::FontId::proportional(11.0),
        Color32::from_gray(140),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_dims_per_arrangement() {
        assert_eq!(grid_dims(Arrange::Columns, 3), (3, 1));
        assert_eq!(grid_dims(Arrange::Rows, 3), (1, 3));
        assert_eq!(grid_dims(Arrange::Grid, 1), (1, 1));
        assert_eq!(grid_dims(Arrange::Grid, 2), (2, 1));
        assert_eq!(grid_dims(Arrange::Grid, 3), (2, 2));
        assert_eq!(grid_dims(Arrange::Grid, 4), (2, 2));
        assert_eq!(grid_dims(Arrange::Grid, 5), (3, 2));
        assert_eq!(grid_dims(Arrange::Grid, 9), (3, 3));
        // zero panels must not divide by zero
        assert_eq!(grid_dims(Arrange::Grid, 0), (1, 1));
        assert_eq!(grid_dims(Arrange::Columns, 0), (1, 1));
    }

    #[test]
    fn grid_always_has_room_for_every_panel() {
        for n in 1..=40 {
            let (c, r) = grid_dims(Arrange::Grid, n);
            assert!(c * r >= n, "{n}: {c}x{r}");
            assert!((c - 1) * r < n || c == 1, "{n}: grid too wide {c}x{r}");
        }
    }
}
