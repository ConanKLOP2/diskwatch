//! Fonts of the window (D108). Segoe UI is installed at start; the large Chinese / Japanese files
//! are read only when a character that needs one of them is about to be shown.
//!
//! The trigger is one hook at the end of every egui pass, of every viewport: it reads the text of
//! everything that pass painted, so no widget has to ask for the fonts itself. A character that
//! neither Segoe UI nor egui's own fonts have gets the first CJK file (in priority order) that has
//! it. Which file has which character is read from the files themselves, not from Unicode ranges.

use eframe::egui::{self, ahash, Shape};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};

const SEGOE: (&str, &str) = ("segoe", r"C:\Windows\Fonts\segoeui.ttf");
/// The CJK fallbacks in priority order; only the files that exist are used.
const CJK: [(&str, &str); 3] = [
    ("cjk-sc", r"C:\Windows\Fonts\msyh.ttc"),
    ("cjk-jp", r"C:\Windows\Fonts\YuGothM.ttc"),
    ("cjk-jp2", r"C:\Windows\Fonts\meiryo.ttc"),
];

/// Which characters a font has: one bit for each code point of the first four planes.
struct Coverage(Vec<u64>);

impl Coverage {
    const LIMIT: u32 = 0x4_0000;

    fn empty() -> Self {
        Self(vec![0; (Self::LIMIT / 64) as usize])
    }

    /// Add the characters of the first face of `bytes` (the face egui uses). A file that cannot
    /// be parsed adds nothing and gives `false`.
    ///
    /// Every code point is asked for, as egui does. `codepoint_ids` is shorter and wrong: it
    /// lists one character per glyph, and many characters share a glyph.
    fn add(&mut self, bytes: &[u8]) -> bool {
        use ab_glyph::Font as _;
        let Ok(font) = ab_glyph::FontRef::try_from_slice_and_index(bytes, 0) else {
            return false;
        };
        for c in (0..Self::LIMIT).filter_map(char::from_u32) {
            if font.glyph_id(c).0 != 0 {
                let c = u32::from(c);
                self.0[(c / 64) as usize] |= 1 << (c % 64);
            }
        }
        true
    }

    fn has(&self, c: char) -> bool {
        let c = u32::from(c);
        self.0
            .get((c / 64) as usize)
            .is_some_and(|word| word & (1 << (c % 64)) != 0)
    }
}

/// The fonts that are always there: Segoe UI and egui's own. Their bytes stay in memory, so each
/// character is simply asked for and no table is built.
struct Base {
    segoe: Option<ab_glyph::FontRef<'static>>,
    builtin: Vec<ab_glyph::FontRef<'static>>,
}

impl Base {
    fn new(segoe: Option<&'static [u8]>) -> Self {
        let parse = |bytes| ab_glyph::FontRef::try_from_slice_and_index(bytes, 0).ok();
        let definitions = egui::FontDefinitions::default();
        let chain = definitions.families.get(&egui::FontFamily::Proportional);
        let builtin = chain
            .into_iter()
            .flatten()
            .filter_map(|name| match definitions.font_data.get(name)?.font {
                std::borrow::Cow::Borrowed(bytes) => parse(bytes),
                std::borrow::Cow::Owned(_) => None,
            })
            .collect();
        Self {
            segoe: segoe.and_then(parse),
            builtin,
        }
    }

    fn has(&self, c: char) -> bool {
        use ab_glyph::Font as _;
        let in_font = |font: &ab_glyph::FontRef<'static>| font.glyph_id(c).0 != 0;
        self.segoe.as_ref().is_some_and(in_font)
            || (!ignored_in_builtin(c) && self.builtin.iter().any(in_font))
    }
}

/// Characters egui never draws from its own fonts (`epaint`'s `FontImpl::ignore_character`).
fn ignored_in_builtin(c: char) -> bool {
    matches!(
        c,
        '\u{534D}' | '\u{5350}' | '\u{E0FF}' | '\u{EFFD}' | '\u{F0FF}' | '\u{F200}'
    )
}

/// One CJK file. Learning which characters it has needs one read; the bytes stay in memory only
/// if a character needs them.
struct CjkFile {
    name: &'static str,
    path: PathBuf,
    coverage: OnceLock<Coverage>,
    /// The bytes of the read that learned `coverage`, until the end of that pass.
    parked: Mutex<Option<Vec<u8>>>,
    /// The bytes lent to egui, for the life of the process.
    data: OnceLock<Option<Vec<u8>>>,
    #[cfg(test)]
    reads: std::sync::atomic::AtomicUsize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl CjkFile {
    fn new(name: &'static str, path: PathBuf) -> Self {
        Self {
            name,
            path,
            coverage: OnceLock::new(),
            parked: Mutex::new(None),
            data: OnceLock::new(),
            #[cfg(test)]
            reads: Default::default(),
        }
    }

    fn read(&self) -> Option<Vec<u8>> {
        #[cfg(test)]
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::fs::read(&self.path).ok()
    }

    fn has(&self, c: char) -> bool {
        self.coverage
            .get_or_init(|| {
                let mut coverage = Coverage::empty();
                if let Some(bytes) = self.read() {
                    if coverage.add(&bytes) {
                        *lock(&self.parked) = Some(bytes);
                    }
                }
                coverage
            })
            .has(c)
    }

    fn bytes(&'static self) -> Option<&'static [u8]> {
        self.data
            .get_or_init(|| lock(&self.parked).take().or_else(|| self.read()))
            .as_deref()
    }
}

/// The font files of one machine, each read at most when it is first needed.
pub(crate) struct Library {
    segoe_path: PathBuf,
    segoe: OnceLock<Option<Vec<u8>>>,
    /// What Segoe UI and egui's own fonts can show: these characters need no CJK file.
    base: OnceLock<Base>,
    cjk: [CjkFile; 3],
}

impl Library {
    fn new(segoe_path: PathBuf, cjk: [PathBuf; 3]) -> Self {
        let mut paths = cjk.into_iter();
        Self {
            segoe_path,
            segoe: OnceLock::new(),
            base: OnceLock::new(),
            cjk: CJK.map(|(name, _)| CjkFile::new(name, paths.next().unwrap_or_default())),
        }
    }

    fn segoe(&'static self) -> Option<&'static [u8]> {
        self.segoe
            .get_or_init(|| std::fs::read(&self.segoe_path).ok())
            .as_deref()
    }

    fn base(&'static self) -> &'static Base {
        self.base.get_or_init(|| Base::new(self.segoe()))
    }

    /// The CJK file `c` needs, as an index into `cjk`. `None`: the fonts at hand show it, or no
    /// file has it.
    fn needed_for(&'static self, c: char) -> Option<usize> {
        if c.is_ascii() || c.is_control() || invisible(c) || self.base().has(c) {
            return None;
        }
        self.cjk.iter().position(|file| file.has(c))
    }

    /// egui's fonts with Segoe UI in front and, behind it, the CJK files of `mask`. The bytes are
    /// lent, not copied: egui clones an owned font again for its parser (D104).
    fn definitions(&'static self, mask: u8) -> egui::FontDefinitions {
        let mut fonts = egui::FontDefinitions::default();
        let mut files: Vec<(&str, &'static [u8])> = Vec::new();
        if let Some(bytes) = self.segoe() {
            files.push((SEGOE.0, bytes));
        }
        for (i, file) in self.cjk.iter().enumerate() {
            if mask & (1 << i) != 0 {
                if let Some(bytes) = file.bytes() {
                    files.push((file.name, bytes));
                }
            }
        }
        for (order, (name, bytes)) in files.into_iter().enumerate() {
            fonts
                .font_data
                .insert(name.into(), egui::FontData::from_static(bytes).into());
            if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                list.insert(order, name.into());
            }
            // monospace text (a command, the AI preview) can hold a file name too
            if name != SEGOE.0 {
                if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                    list.push(name.into());
                }
            }
        }
        fonts
    }
}

/// Characters egui draws with no width, whatever the font (`epaint`'s own list), and the thin
/// space it makes from the space. A file name may hold them; no font is needed.
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{2009}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn system() -> &'static Library {
    static SYSTEM: LazyLock<Library> =
        LazyLock::new(|| Library::new(PathBuf::from(SEGOE.1), CJK.map(|(_, p)| PathBuf::from(p))));
    &SYSTEM
}

/// What one egui context has seen and installed.
struct State {
    library: &'static Library,
    /// Characters already looked up: each one is looked up once.
    seen: ahash::HashSet<char>,
    /// CJK files the characters seen so far need (bit = index).
    wanted: u8,
    /// CJK files given to egui.
    applied: u8,
}

impl State {
    fn look_at(&mut self, text: &str) {
        // the cheap way out for most of a Latin screen
        if text.is_ascii() {
            return;
        }
        for c in text.chars() {
            if !c.is_ascii() && self.seen.insert(c) {
                if let Some(i) = self.library.needed_for(c) {
                    self.wanted |= 1 << i;
                }
            }
        }
    }

    fn look_at_shape(&mut self, shape: &Shape) {
        match shape {
            Shape::Text(text) => self.look_at(&text.galley.job.text),
            Shape::Vec(shapes) => shapes.iter().for_each(|s| self.look_at_shape(s)),
            _ => {}
        }
    }

    /// Give egui the files that are wanted and not there yet. They are used from the next pass.
    fn apply(&mut self, ctx: &egui::Context) {
        if self.wanted != self.applied {
            self.applied = self.wanted;
            ctx.set_fonts(self.library.definitions(self.applied));
            ctx.request_repaint();
        }
        for file in &self.library.cjk {
            lock(&file.parked).take();
        }
    }
}

type Shared = Arc<Mutex<State>>;

fn state_id() -> egui::Id {
    egui::Id::new("lazy-fonts")
}

fn state(ctx: &egui::Context) -> Option<Shared> {
    ctx.data(|d| d.get_temp::<Shared>(state_id()))
}

/// Install the Latin font and watch what is painted for characters that need more.
pub(crate) fn install(ctx: &egui::Context) {
    install_from(ctx, system());
}

fn install_from(ctx: &egui::Context, library: &'static Library) {
    // a second call must not add a second hook, nor take back what was loaded
    if let Some(shared) = state(ctx) {
        let applied = lock(&shared).applied;
        ctx.set_fonts(library.definitions(applied));
        return;
    }
    ctx.set_fonts(library.definitions(0));
    let shared: Shared = Arc::new(Mutex::new(State {
        library,
        seen: Default::default(),
        wanted: 0,
        applied: 0,
    }));
    ctx.data_mut(|d| d.insert_temp(state_id(), shared.clone()));
    ctx.on_end_pass("lazy fonts", Arc::new(move |ctx| end_of_pass(ctx, &shared)));
}

fn end_of_pass(ctx: &egui::Context, shared: &Shared) {
    // Every layer, also the ones no `Area` owns: egui only lets a copy be walked. The copy is
    // cheap (galleys and meshes are shared).
    let mut layers = ctx.graphics(Clone::clone);
    let shapes = layers.drain(&[], &Default::default());
    let mut state = lock(shared);
    for clipped in &shapes {
        state.look_at_shape(&clipped.shape);
    }
    // New fonts only at the end of the main window's pass. A disk window is drawn in the middle
    // of it, and egui takes new fonts at the next pass that begins: the one of a second disk
    // window would throw away the glyphs the main window is already drawn with.
    if ctx.viewport_id() == egui::ViewportId::ROOT {
        state.apply(ctx);
    }
}

/// Load what `texts` need before they are painted, so the first frame has no boxes. Used at
/// start-up, before the first pass.
pub(crate) fn preload<'a>(ctx: &egui::Context, texts: impl IntoIterator<Item = &'a str>) {
    if let Some(shared) = state(ctx) {
        let mut state = lock(&shared);
        texts.into_iter().for_each(|t| state.look_at(t));
        state.apply(ctx);
    }
}

/// Whether a CJK font has been loaded.
pub(crate) fn cjk_loaded(ctx: &egui::Context) -> bool {
    state(ctx).is_some_and(|s| lock(&s).applied != 0)
}

/// The characters painted so far that Segoe UI and egui's own fonts do not have.
#[cfg(test)]
pub(crate) fn beyond_latin(ctx: &egui::Context) -> Vec<char> {
    let shared = state(ctx).expect("fonts installed");
    let state = lock(&shared);
    let library = state.library;
    state
        .seen
        .iter()
        .copied()
        .filter(|&c| !c.is_control() && !invisible(c) && !library.base().has(c))
        .collect()
}

#[cfg(test)]
#[path = "fonts_tests.rs"]
mod tests;
