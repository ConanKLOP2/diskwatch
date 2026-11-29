//! UI texts in several languages. English is the default; the language can be changed in the
//! window or with `--lang en|vi|zh|ja`. Nothing is stored on disk.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Vi,
    Zh,
    Ja,
}

impl Lang {
    pub const ALL: [Lang; 4] = [Lang::En, Lang::Vi, Lang::Zh, Lang::Ja];

    /// Name of the language in that language (shown in the selector).
    pub fn name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Vi => "Tiếng Việt",
            Lang::Zh => "中文",
            Lang::Ja => "日本語",
        }
    }

    /// Parse `en`, `vi`, `zh`, `ja` (also `en-US`, `zh-CN`...). Unknown values give `None`.
    pub fn parse(s: &str) -> Option<Lang> {
        let code = s.trim().to_ascii_lowercase();
        let base = code.split(['-', '_']).next().unwrap_or("");
        match base {
            "en" => Some(Lang::En),
            "vi" => Some(Lang::Vi),
            "zh" => Some(Lang::Zh),
            "ja" => Some(Lang::Ja),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Text {
    ModeTabs,
    ModeSide,
    ModeMonitor,
    AvgWindow,
    EtwRunning,
    Demo,
    NeedsAdmin,
    RestartAdmin,
    EtwError,
    Waiting,
    ColDisk,
    ColVolumes,
    ColRead,
    ColWrite,
    ColQueue,
    ColResponse,
    ColActive,
    ColFree,
    ColName,
    ColTotal,
    ColFile,
    ColProcess,
    OpenWindow,
    Filter,
    FilterHint,
    Clear,
    ProcessesHeader,
    FilesHeader,
    NeedsAdminPanel,
    Seconds,
    Language,
    PaneStorage,
    PaneDisk,
    PaneGraph,
    PaneProcesses,
    PaneFiles,
    AddPanel,
    Layout,
    DragHint,
}

impl Text {
    #[cfg(test)]
    pub const ALL: [Text; 39] = [
        Text::ModeTabs,
        Text::ModeSide,
        Text::ModeMonitor,
        Text::AvgWindow,
        Text::EtwRunning,
        Text::Demo,
        Text::NeedsAdmin,
        Text::RestartAdmin,
        Text::EtwError,
        Text::Waiting,
        Text::ColDisk,
        Text::ColVolumes,
        Text::ColRead,
        Text::ColWrite,
        Text::ColQueue,
        Text::ColResponse,
        Text::ColActive,
        Text::ColFree,
        Text::ColName,
        Text::ColTotal,
        Text::ColFile,
        Text::ColProcess,
        Text::OpenWindow,
        Text::Filter,
        Text::FilterHint,
        Text::Clear,
        Text::ProcessesHeader,
        Text::FilesHeader,
        Text::NeedsAdminPanel,
        Text::Seconds,
        Text::Language,
        Text::PaneStorage,
        Text::PaneDisk,
        Text::PaneGraph,
        Text::PaneProcesses,
        Text::PaneFiles,
        Text::AddPanel,
        Text::Layout,
        Text::DragHint,
    ];
}

pub fn t(lang: Lang, key: Text) -> &'static str {
    match lang {
        Lang::En => en(key),
        Lang::Vi => vi(key),
        Lang::Zh => zh(key),
        Lang::Ja => ja(key),
    }
}

fn en(k: Text) -> &'static str {
    use Text::*;
    match k {
        ModeTabs => "One disk (tabs)",
        ModeSide => "Disks side by side",
        ModeMonitor => "Resource Monitor layout",
        AvgWindow => "Averaging window:",
        EtwRunning => "ETW: collecting processes/files",
        Demo => "Demo data",
        NeedsAdmin => "Not running as Administrator: per-disk totals only",
        RestartAdmin => "Restart as Administrator",
        EtwError => "ETW error",
        Waiting => "Waiting for disk data...",
        ColDisk => "Disk",
        ColVolumes => "Volumes",
        ColRead => "Read",
        ColWrite => "Write",
        ColQueue => "Queue",
        ColResponse => "Response",
        ColActive => "Active time",
        ColFree => "Free",
        ColName => "Name",
        ColTotal => "Total",
        ColFile => "File",
        ColProcess => "Process",
        OpenWindow => "Open in new window",
        Filter => "Filter:",
        FilterHint => "process name or path",
        Clear => "Clear",
        ProcessesHeader => "Processes with disk activity",
        FilesHeader => "Disk activity (files)",
        NeedsAdminPanel => {
            "Administrator rights are needed to see which processes and files use this disk."
        }
        Seconds => "s",
        Language => "Language",
        PaneStorage => "Storage",
        PaneDisk => "Whole disk",
        PaneGraph => "Graph",
        PaneProcesses => "Processes",
        PaneFiles => "Files",
        AddPanel => "Add panel",
        Layout => "Layout:",
        DragHint => "Drag tabs to split, move or float panels; use + to add more",
    }
}

fn vi(k: Text) -> &'static str {
    use Text::*;
    match k {
        ModeTabs => "Từng ổ (tab)",
        ModeSide => "Nhiều ổ cạnh nhau",
        ModeMonitor => "Kiểu Resource Monitor",
        AvgWindow => "Cửa sổ trung bình:",
        EtwRunning => "ETW: đang thu process/file",
        Demo => "Dữ liệu demo",
        NeedsAdmin => "Chưa có quyền Administrator: chỉ có số liệu theo ổ",
        RestartAdmin => "Chạy lại với quyền Administrator",
        EtwError => "ETW lỗi",
        Waiting => "Đang chờ số liệu từ các ổ đĩa...",
        ColDisk => "Ổ đĩa",
        ColVolumes => "Ổ logic",
        ColRead => "Đọc",
        ColWrite => "Ghi",
        ColQueue => "Hàng đợi",
        ColResponse => "Phản hồi",
        ColActive => "Thời gian hoạt động",
        ColFree => "Còn trống",
        ColName => "Tên",
        ColTotal => "Tổng",
        ColFile => "File",
        ColProcess => "Process",
        OpenWindow => "Mở cửa sổ riêng",
        Filter => "Lọc:",
        FilterHint => "tên process hoặc đường dẫn",
        Clear => "Xóa",
        ProcessesHeader => "Process có hoạt động đĩa",
        FilesHeader => "Hoạt động file",
        NeedsAdminPanel => "Cần quyền Administrator để biết process và file nào đang dùng ổ này.",
        Seconds => "giây",
        Language => "Ngôn ngữ",
        PaneStorage => "Lưu trữ",
        PaneDisk => "Cả ổ đĩa",
        PaneGraph => "Đồ thị",
        PaneProcesses => "Process",
        PaneFiles => "File",
        AddPanel => "Thêm panel",
        Layout => "Bố cục:",
        DragHint => "Kéo tab để chia, di chuyển hoặc tách panel; dùng + để thêm",
    }
}

fn zh(k: Text) -> &'static str {
    use Text::*;
    match k {
        ModeTabs => "单个磁盘（标签页）",
        ModeSide => "多个磁盘并排",
        ModeMonitor => "资源监视器布局",
        AvgWindow => "平均窗口：",
        EtwRunning => "ETW：正在采集进程/文件",
        Demo => "演示数据",
        NeedsAdmin => "未以管理员身份运行：仅显示各磁盘总量",
        RestartAdmin => "以管理员身份重新运行",
        EtwError => "ETW 错误",
        Waiting => "正在等待磁盘数据...",
        ColDisk => "磁盘",
        ColVolumes => "卷",
        ColRead => "读取",
        ColWrite => "写入",
        ColQueue => "队列",
        ColResponse => "响应",
        ColActive => "活动时间",
        ColFree => "可用",
        ColName => "名称",
        ColTotal => "总计",
        ColFile => "文件",
        ColProcess => "进程",
        OpenWindow => "在新窗口中打开",
        Filter => "筛选：",
        FilterHint => "进程名或路径",
        Clear => "清除",
        ProcessesHeader => "有磁盘活动的进程",
        FilesHeader => "磁盘活动（文件）",
        NeedsAdminPanel => "需要管理员权限才能查看哪些进程和文件在使用此磁盘。",
        Seconds => "秒",
        Language => "语言",
        PaneStorage => "存储",
        PaneDisk => "整个磁盘",
        PaneGraph => "图表",
        PaneProcesses => "进程",
        PaneFiles => "文件",
        AddPanel => "添加面板",
        Layout => "布局：",
        DragHint => "拖动标签页可拆分、移动或浮动面板；点击 + 添加更多",
    }
}

fn ja(k: Text) -> &'static str {
    use Text::*;
    match k {
        ModeTabs => "1台ずつ（タブ）",
        ModeSide => "複数ディスクを並べて表示",
        ModeMonitor => "リソースモニター形式",
        AvgWindow => "平均する時間:",
        EtwRunning => "ETW: プロセス/ファイルを収集中",
        Demo => "デモデータ",
        NeedsAdmin => "管理者として実行されていません: ディスクごとの合計のみ",
        RestartAdmin => "管理者として再起動",
        EtwError => "ETW エラー",
        Waiting => "ディスクのデータを待っています...",
        ColDisk => "ディスク",
        ColVolumes => "ボリューム",
        ColRead => "読み取り",
        ColWrite => "書き込み",
        ColQueue => "キュー",
        ColResponse => "応答",
        ColActive => "アクティブ時間",
        ColFree => "空き",
        ColName => "名前",
        ColTotal => "合計",
        ColFile => "ファイル",
        ColProcess => "プロセス",
        OpenWindow => "別ウィンドウで開く",
        Filter => "フィルター:",
        FilterHint => "プロセス名またはパス",
        Clear => "クリア",
        ProcessesHeader => "ディスクを使用しているプロセス",
        FilesHeader => "ディスクアクティビティ（ファイル）",
        NeedsAdminPanel => {
            "このディスクを使用しているプロセスとファイルを表示するには管理者権限が必要です。"
        }
        Seconds => "秒",
        Language => "言語",
        PaneStorage => "ストレージ",
        PaneDisk => "ディスク全体",
        PaneGraph => "グラフ",
        PaneProcesses => "プロセス",
        PaneFiles => "ファイル",
        AddPanel => "パネルを追加",
        Layout => "レイアウト:",
        DragHint => "タブをドラッグして分割・移動・分離できます。+ で追加",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_is_the_default() {
        assert_eq!(Lang::default(), Lang::En);
    }

    #[test]
    fn every_language_has_every_text() {
        for lang in Lang::ALL {
            for key in Text::ALL {
                assert!(!t(lang, key).trim().is_empty(), "{lang:?} {key:?} is empty");
            }
        }
    }

    #[test]
    fn languages_differ_from_english() {
        // A copy-paste of the English text would defeat the translation.
        for lang in [Lang::Vi, Lang::Zh, Lang::Ja] {
            let same = Text::ALL
                .iter()
                .filter(|k| t(lang, **k) == t(Lang::En, **k))
                .count();
            // A few words are legitimately identical (e.g. "File", "Process").
            assert!(same <= 4, "{lang:?} has {same} untranslated texts");
        }
    }

    #[test]
    fn parses_language_codes() {
        assert_eq!(Lang::parse("en"), Some(Lang::En));
        assert_eq!(Lang::parse("VI"), Some(Lang::Vi));
        assert_eq!(Lang::parse("zh-CN"), Some(Lang::Zh));
        assert_eq!(Lang::parse("ja_JP"), Some(Lang::Ja));
        assert_eq!(Lang::parse("xx"), None);
        assert_eq!(Lang::parse(""), None);
    }

    #[test]
    fn all_lists_are_complete() {
        assert_eq!(Lang::ALL.len(), 4);
        // Text::ALL must contain each variant once: no duplicates.
        let mut v: Vec<String> = Text::ALL.iter().map(|k| format!("{k:?}")).collect();
        v.sort();
        v.dedup();
        assert_eq!(v.len(), Text::ALL.len());
    }
}
