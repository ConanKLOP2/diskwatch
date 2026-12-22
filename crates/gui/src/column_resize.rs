//! Dragging the column borders of the process and file tables (D86). The first column (name or
//! path) takes what the others leave, so every other column is sized by the border on its LEFT:
//! the border follows the pointer and only the first column gives or takes the room. A double
//! click on a border restores that column. All process tables share their widths, and all file
//! tables theirs; they are saved only with Remember settings.

use crate::layout::NAME_FLOOR;
use eframe::egui::{self, Id, Rect, Ui};

/// The narrowest a dragged column gets.
pub const MIN_W: f32 = 28.0;
/// Half the width of the strip around a border that takes the pointer.
const GRAB: f32 = 4.0;

/// The columns after the first one, by what they show: stable while narrow panels hide some.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Col {
    Process,
    Pid,
    Read,
    Write,
    Total,
    Response,
    Ops,
}

const COLS: usize = 7;

/// What the user added to (or took from) the default width of each column.
pub type Extra = [f32; COLS];

/// The largest change of a width that is taken from a settings file.
const MAX_EXTRA: f32 = 2000.0;

/// The saved form of one table's widths, if it is one: a number for every column, in reason.
pub fn extra_from(values: &[f64]) -> Option<Extra> {
    let mut e = Extra::default();
    if values.len() != e.len() {
        return None;
    }
    for (to, v) in e.iter_mut().zip(values) {
        let v = *v as f32;
        if !v.is_finite() || v.abs() > MAX_EXTRA {
            return None;
        }
        *to = v;
    }
    Some(e)
}

/// The columns the user hid, one bit per `Col` (D133). The first column (name or path) cannot be
/// hidden. Shared by every table of a kind, like the widths, and saved only with Remember settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hidden(pub u8);

impl Hidden {
    /// Every bit that names a column.
    const ALL: u8 = (1 << COLS) - 1;

    fn bit(c: Col) -> u8 {
        1 << (c as u8)
    }

    pub fn hides(self, c: Col) -> bool {
        self.0 & Self::bit(c) != 0
    }

    pub fn shows(self, c: Col) -> bool {
        !self.hides(c)
    }

    /// With `c` shown (`true`) or hidden (`false`).
    pub fn with(self, c: Col, shown: bool) -> Self {
        if shown {
            Self(self.0 & !Self::bit(c))
        } else {
            Self(self.0 | Self::bit(c))
        }
    }

    /// The saved form of a choice, if it is one: no bit that names no column.
    pub fn from_saved(n: u64) -> Option<Self> {
        u8::try_from(n)
            .ok()
            .filter(|b| b & !Self::ALL == 0)
            .map(Self)
    }
}

/// The columns of this kind of table that the user hid.
pub fn hidden(ctx: &egui::Context, table: Table) -> Hidden {
    ctx.data(|d| d.get_temp(table.hidden_id()))
        .unwrap_or_default()
}

pub fn set_hidden(ctx: &egui::Context, table: Table, h: Hidden) {
    ctx.data_mut(|d| d.insert_temp(table.hidden_id(), h));
}

/// The two kinds of table that have widths of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    Processes,
    Files,
}

impl Table {
    fn id(self) -> Id {
        Id::new(("column-widths", self == Table::Files))
    }

    fn hidden_id(self) -> Id {
        Id::new(("hidden-columns", self == Table::Files))
    }
}

/// The widths of both kinds of table, as kept and saved. All zero = the defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Widths {
    pub processes: Extra,
    pub files: Extra,
    pub hidden_processes: Hidden,
    pub hidden_files: Hidden,
}

impl Widths {
    /// What the tables of this window use now.
    pub fn read(ctx: &egui::Context) -> Self {
        let get = |t: Table| ctx.data(|d| d.get_temp(t.id())).unwrap_or_default();
        Self {
            processes: get(Table::Processes),
            files: get(Table::Files),
            hidden_processes: hidden(ctx, Table::Processes),
            hidden_files: hidden(ctx, Table::Files),
        }
    }

    /// Give the tables these widths.
    pub fn write(&self, ctx: &egui::Context) {
        ctx.data_mut(|d| {
            d.insert_temp(Table::Processes.id(), self.processes);
            d.insert_temp(Table::Files.id(), self.files);
            d.insert_temp(Table::Processes.hidden_id(), self.hidden_processes);
            d.insert_temp(Table::Files.hidden_id(), self.hidden_files);
        });
    }
}

/// Widths of the shown columns for these defaults and drags, and of the first column, which has
/// `name_w` when nothing was dragged. When a narrower panel no longer has room for what was
/// added, the additions shrink alike so that the first column keeps `NAME_FLOOR`.
fn fit(shown: &[(Col, f32)], extra: &Extra, name_w: f32) -> (f32, Vec<f32>) {
    let added: Vec<f32> = shown
        .iter()
        .map(|(c, base)| (base + extra[*c as usize]).max(MIN_W) - base)
        .collect();
    let grown: f32 = added.iter().filter(|a| **a > 0.0).sum();
    let net: f32 = added.iter().sum();
    let over = net - (name_w - NAME_FLOOR).max(0.0);
    let keep = if over > 0.0 && grown > 0.0 {
        ((grown - over) / grown).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let widths: Vec<f32> = shown
        .iter()
        .zip(&added)
        .map(|((_, base), a)| base + if *a > 0.0 { a * keep } else { *a })
        .collect();
    let used: f32 = widths.iter().zip(shown).map(|(w, (_, b))| w - b).sum();
    ((name_w - used).max(NAME_FLOOR), widths)
}

/// The new width of a column whose left border moved by `dx` (right is positive).
fn dragged(width: f32, dx: f32, name: f32) -> f32 {
    let most = width + (name - NAME_FLOOR).max(0.0);
    (width - dx).clamp(MIN_W, most.max(MIN_W))
}

/// The x of each column's left border (the middle of the gap before it), for a table starting at
/// `left` whose first column is `name_w` wide and whose cells are `gap` apart.
fn borders_x(left: f32, name_w: f32, widths: &[f32], gap: f32) -> Vec<f32> {
    let mut x = left + name_w + gap * 0.5;
    widths
        .iter()
        .map(|w| {
            let here = x;
            x += w + gap;
            here
        })
        .collect()
}

/// The column widths of one table for this frame.
pub struct Columns {
    table: Table,
    /// Of this table on screen: its borders' ids.
    id: Id,
    shown: Vec<(Col, f32)>,
    widths: Vec<f32>,
    pub name_w: f32,
    /// Where the table starts.
    left: f32,
    top: f32,
}

impl Columns {
    /// `shown`: the columns after the first, in order, with their default widths.
    pub fn new(ui: &Ui, table: Table, shown: Vec<(Col, f32)>, name_w: f32) -> Self {
        let id = ui.id().with("column-borders");
        let extra: Extra = ui.data(|d| d.get_temp(table.id())).unwrap_or_default();
        let (name_w, widths) = fit(&shown, &extra, name_w);
        let at = ui.cursor().min;
        Self {
            table,
            id,
            shown,
            widths,
            name_w,
            left: at.x,
            top: at.y,
        }
    }

    /// The widths of the columns after the first.
    pub fn widths(&self) -> &[f32] {
        &self.widths
    }

    /// Draw the borders down to `bottom` and take drags on them. Call after the table, so that
    /// the borders are above the rows.
    pub fn borders(&self, ui: &Ui, bottom: f32) {
        let top = self.top;
        let xs = borders_x(
            self.left,
            self.name_w,
            &self.widths,
            ui.spacing().item_spacing.x,
        );
        let key = self.table.id();
        let mut extra: Extra = ui.data(|d| d.get_temp(key)).unwrap_or_default();
        for (i, (col, base)) in self.shown.iter().enumerate() {
            let x = xs[i];
            let strip = Rect::from_x_y_ranges(x - GRAB..=x + GRAB, top..=bottom);
            let r = ui.interact(
                strip,
                self.id.with(("border", *col as usize)),
                egui::Sense::click_and_drag(),
            );
            if r.double_clicked() {
                extra[*col as usize] = 0.0;
                ui.data_mut(|d| d.insert_temp(key, extra));
                ui.ctx().request_repaint();
            } else if let Some(at) = r.interact_pointer_pos().filter(|_| r.dragged()) {
                // from where the border is, not the frame's delta: nothing is lost to the
                // distance a press moves before it counts as a drag
                let dx = at.x - x;
                if dx.abs() > 0.1 {
                    extra[*col as usize] = dragged(self.widths[i], dx, self.name_w) - base;
                    ui.data_mut(|d| d.insert_temp(key, extra));
                    ui.ctx().request_repaint();
                }
            }
            let widgets = &ui.visuals().widgets;
            let stroke = if r.dragged() {
                widgets.active.bg_stroke
            } else if r.hovered() {
                widgets.hovered.bg_stroke
            } else {
                widgets.noninteractive.bg_stroke
            };
            if r.hovered() || r.dragged() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeColumn);
            }
            ui.painter().vline(x, top..=bottom, stroke);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOWN: [(Col, f32); 2] = [(Col::Read, 80.0), (Col::Write, 80.0)];

    #[test]
    fn hidden_columns_toggle_one_bit_each_and_a_saved_choice_must_name_columns() {
        let h = Hidden::default().with(Col::Read, false);
        assert!(h.hides(Col::Read) && h.shows(Col::Write));
        assert_eq!(h.with(Col::Read, true), Hidden::default());
        assert_eq!(h.with(Col::Read, false), h, "hiding twice changes nothing");
        assert_eq!(Hidden::from_saved(0b101), Some(Hidden(0b101)));
        assert_eq!(Hidden::from_saved(127), Some(Hidden(127)), "all seven");
        assert_eq!(Hidden::from_saved(128), None, "a bit that is no column");
        assert_eq!(Hidden::from_saved(256), None);
    }

    fn extra(read: f32, write: f32) -> Extra {
        let mut e = Extra::default();
        e[Col::Read as usize] = read;
        e[Col::Write as usize] = write;
        e
    }

    #[test]
    fn the_first_column_gives_and_takes_the_room() {
        assert_eq!(
            fit(&SHOWN, &extra(0.0, 0.0), 200.0),
            (200.0, vec![80.0, 80.0])
        );
        assert_eq!(
            fit(&SHOWN, &extra(30.0, -20.0), 200.0),
            (190.0, vec![110.0, 60.0])
        );
        // never narrower than the minimum
        assert_eq!(fit(&SHOWN, &extra(-500.0, 0.0), 200.0).1[0], MIN_W);
    }

    #[test]
    fn a_narrower_panel_shrinks_what_was_added() {
        let (name, w) = fit(&SHOWN, &extra(100.0, 100.0), NAME_FLOOR + 50.0);
        assert_eq!((name, w), (NAME_FLOOR, vec![105.0, 105.0]));
        let (name, w) = fit(&SHOWN, &extra(100.0, 0.0), 0.0);
        assert_eq!((name, w), (NAME_FLOOR, vec![80.0, 80.0]));
    }

    #[test]
    fn borders_sit_in_the_gaps_between_the_columns() {
        assert_eq!(
            borders_x(10.0, 200.0, &[80.0, 60.0], 8.0),
            vec![214.0, 302.0]
        );
    }

    #[test]
    fn saved_widths_are_taken_only_whole_and_in_reason() {
        assert_eq!(extra_from(&[0.0; COLS]), Some(Extra::default()));
        assert_eq!(extra_from(&[-20.5; COLS]), Some([-20.5; COLS]));
        assert_eq!(extra_from(&[0.0; COLS - 1]), None);
        assert_eq!(extra_from(&[0.0; COLS + 1]), None);
        for bad in [f64::NAN, f64::INFINITY, 1e30, -2001.0] {
            let mut v = [0.0; COLS];
            v[3] = bad;
            assert_eq!(extra_from(&v), None, "{bad}");
        }
    }

    #[test]
    fn the_border_follows_the_pointer_within_limits() {
        assert_eq!(dragged(80.0, -25.0, 200.0), 105.0);
        assert_eq!(dragged(80.0, 25.0, 200.0), 55.0);
        assert_eq!(dragged(80.0, 500.0, 200.0), MIN_W);
        assert_eq!(dragged(80.0, -500.0, 200.0), 80.0 + 200.0 - NAME_FLOOR);
        assert_eq!(dragged(80.0, -500.0, NAME_FLOOR), 80.0);
    }
}
