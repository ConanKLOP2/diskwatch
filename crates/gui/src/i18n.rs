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

    /// The language code sent to the AI model: `en`, `vi`, `zh` or `ja`.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Vi => "vi",
            Lang::Zh => "zh",
            Lang::Ja => "ja",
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
    PdhError,
    AiError,
    NoRows,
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
    FilterShortcut,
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
    PaneFindings,
    PaneAi,
    PaneBridge,
    BridgeAllow,
    BridgeWarning,
    BridgePaths,
    BridgePathNone,
    BridgePathExt,
    BridgePathFull,
    BridgeFullCaution,
    BridgeProcNames,
    BridgeNotSaved,
    BridgeStatusOff,
    BridgeStatusRunning,
    BridgeClients,
    BridgeStatusError,
    BridgeErrorHint,
    NoFindings,
    SevCritical,
    SevWarning,
    SevInfo,
    MachineWide,
    AiKey,
    AiKeyHint,
    AiUseEnv,
    AiEnvMissing,
    AiForget,
    AiModel,
    AiMaxTokens,
    AiPrivacy,
    AiPathsNone,
    AiPathsExt,
    AiPathsFull,
    AiProcNames,
    AiConsent,
    AiPreview,
    AiAnalyze,
    AiAuto,
    AiEvery,
    AiMinutes,
    AiIdle,
    AiRunning,
    AiLastRun,
    AiCopy,
    AiNeedKey,
    AiNeedConsent,
    AiRateLimited,
    AiAnswer,
    AiPreviewTitle,
    AlertsSwitch,
    FlashTaskbar,
    LogAlerts,
    LogAlertsOff,
    DemoStats,
    AlertsSection,
    AlertDetails,
    AlertDismiss,
    AlertIgnore,
    AlertMore,
    AlertDuration,
    AlertTry,
    AlertCopy,
    Pause,
    Resume,
    CopyRow,
    CopyTable,
}

impl Text {
    #[cfg(test)]
    pub const ALL: [Text; 109] = [
        Text::ModeTabs,
        Text::ModeSide,
        Text::ModeMonitor,
        Text::AvgWindow,
        Text::EtwRunning,
        Text::Demo,
        Text::NeedsAdmin,
        Text::RestartAdmin,
        Text::EtwError,
        Text::PdhError,
        Text::AiError,
        Text::NoRows,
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
        Text::FilterShortcut,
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
        Text::PaneFindings,
        Text::PaneAi,
        Text::PaneBridge,
        Text::BridgeAllow,
        Text::BridgeWarning,
        Text::BridgePaths,
        Text::BridgePathNone,
        Text::BridgePathExt,
        Text::BridgePathFull,
        Text::BridgeFullCaution,
        Text::BridgeProcNames,
        Text::BridgeNotSaved,
        Text::BridgeStatusOff,
        Text::BridgeStatusRunning,
        Text::BridgeClients,
        Text::BridgeStatusError,
        Text::BridgeErrorHint,
        Text::NoFindings,
        Text::SevCritical,
        Text::SevWarning,
        Text::SevInfo,
        Text::MachineWide,
        Text::AiKey,
        Text::AiKeyHint,
        Text::AiUseEnv,
        Text::AiEnvMissing,
        Text::AiForget,
        Text::AiModel,
        Text::AiMaxTokens,
        Text::AiPrivacy,
        Text::AiPathsNone,
        Text::AiPathsExt,
        Text::AiPathsFull,
        Text::AiProcNames,
        Text::AiConsent,
        Text::AiPreview,
        Text::AiAnalyze,
        Text::AiAuto,
        Text::AiEvery,
        Text::AiMinutes,
        Text::AiIdle,
        Text::AiRunning,
        Text::AiLastRun,
        Text::AiCopy,
        Text::AiNeedKey,
        Text::AiNeedConsent,
        Text::AiRateLimited,
        Text::AiAnswer,
        Text::AiPreviewTitle,
        Text::AlertsSwitch,
        Text::FlashTaskbar,
        Text::LogAlerts,
        Text::LogAlertsOff,
        Text::DemoStats,
        Text::AlertsSection,
        Text::AlertDetails,
        Text::AlertDismiss,
        Text::AlertIgnore,
        Text::AlertMore,
        Text::AlertDuration,
        Text::AlertTry,
        Text::AlertCopy,
        Text::Pause,
        Text::Resume,
        Text::CopyRow,
        Text::CopyTable,
    ];
}

/// `Disk 1  D:` in the chosen language (the label part is omitted when empty).
pub fn disk_title(lang: Lang, disk: u32, label: &str) -> String {
    format!("{} {disk}  {label}", t(lang, Text::ColDisk))
        .trim_end()
        .to_string()
}

/// The live status line: events lost by ETW (`None` = unknown), dropped by backpressure,
/// and rows with no name or no volume.
pub fn etw_stats(
    lang: Lang,
    lost: Option<u64>,
    dropped: u64,
    unnamed: u64,
    unmapped: u64,
) -> String {
    let lost = lost.map_or("?".to_string(), |v| v.to_string());
    match lang {
        Lang::En => format!("lost by ETW: {lost}   dropped: {dropped}   unnamed: {unnamed}   unmapped: {unmapped}"),
        Lang::Vi => format!("ETW làm mất: {lost}   bỏ qua: {dropped}   chưa có tên: {unnamed}   chưa gán ổ: {unmapped}"),
        Lang::Zh => format!("ETW 丢失：{lost}   丢弃：{dropped}   无名称：{unnamed}   未映射：{unmapped}"),
        Lang::Ja => format!("ETW 損失：{lost}   破棄：{dropped}   名前なし：{unnamed}   未割り当て：{unmapped}"),
    }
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
        PdhError => "PDH error",
        AiError => "AI error",
        NoRows => "No rows match the filter.",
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
        FilterShortcut => "Ctrl+F focuses this box, Esc clears it",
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
        PaneFindings => "Findings",
        PaneAi => "AI analysis",
        PaneBridge => "AI bridge (MCP)",
        BridgeAllow => "Allow AI agents to read disk data (MCP bridge)",
        BridgeWarning => "Warning: every process of your Windows account, including an AI agent, can read what this allows. File names are hidden by default.",
        BridgePaths => "File names an agent may see:",
        BridgePathNone => "None (hidden)",
        BridgePathExt => "Extension only (C:\\*.ext)",
        BridgePathFull => "Full path",
        BridgeFullCaution => "Full paths reveal what you do on this computer.",
        BridgeProcNames => "Share process names",
        BridgeNotSaved => "Not remembered: it is off again every time diskwatch starts. Nothing is written to disk.",
        BridgeStatusOff => "Off",
        BridgeStatusRunning => "Running",
        BridgeClients => "clients connected",
        BridgeStatusError => "Error",
        BridgeErrorHint => "Another program (or another diskwatch with the bridge on) may already use the pipe name.",
        NoFindings => "No anomalies detected",
        SevCritical => "Critical",
        SevWarning => "Warning",
        SevInfo => "Info",
        MachineWide => "Machine",
        AiKey => "API key:",
        AiKeyHint => "kept in memory only, never saved",
        AiUseEnv => "Use ANTHROPIC_API_KEY",
        AiEnvMissing => "ANTHROPIC_API_KEY is not set",
        AiForget => "Forget key",
        AiModel => "Model:",
        AiMaxTokens => "Max tokens:",
        AiPrivacy => "Privacy: what leaves this machine",
        AiPathsNone => "No file names",
        AiPathsExt => "Drive and extension only",
        AiPathsFull => "Full paths",
        AiProcNames => "Send process names",
        AiConsent => "I understand that this data is sent to Anthropic",
        AiPreview => "Preview what will be sent",
        AiAnalyze => "Analyze now",
        AiAuto => "Automatic analysis",
        AiEvery => "every",
        AiMinutes => "min",
        AiIdle => "Idle",
        AiRunning => "Running...",
        AiLastRun => "Last run",
        AiCopy => "Copy",
        AiNeedKey => "Enter an API key first",
        AiNeedConsent => "Tick the consent box first",
        AiRateLimited => "Too soon after the previous request, wait",
        AiAnswer => "Answer",
        AiPreviewTitle => "Exactly what will be sent",
        AlertsSwitch => "Alerts",
        FlashTaskbar => "Flash the taskbar",
        LogAlerts => "Log alerts to a file",
        LogAlertsOff => "Unavailable: demo mode never writes a log, or the log folder could not be determined.",
        DemoStats => "demo data (synthetic)",
        AlertsSection => "Alerts",
        AlertDetails => "Details",
        AlertDismiss => "Dismiss",
        AlertIgnore => "Ignore process",
        AlertMore => "+{} more",
        AlertDuration => "for {} min",
        AlertTry => "What you can try (text only, never run by diskwatch):",
        AlertCopy => "Copy",
        Pause => "Pause",
        Resume => "Resume",
        CopyRow => "Copy row",
        CopyTable => "Copy table",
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
        PdhError => "PDH lỗi",
        AiError => "AI lỗi",
        NoRows => "Không có dòng nào khớp bộ lọc.",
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
        ColFile => "Tệp",
        ColProcess => "Tiến trình",
        OpenWindow => "Mở cửa sổ riêng",
        Filter => "Lọc:",
        FilterHint => "tên process hoặc đường dẫn",
        FilterShortcut => "Ctrl+F để nhập bộ lọc, Esc để xóa",
        Clear => "Xóa",
        ProcessesHeader => "Process có hoạt động đĩa",
        FilesHeader => "Hoạt động file",
        NeedsAdminPanel => "Cần quyền Administrator để biết process và file nào đang dùng ổ này.",
        Seconds => "giây",
        Language => "Ngôn ngữ",
        PaneStorage => "Lưu trữ",
        PaneDisk => "Cả ổ đĩa",
        PaneGraph => "Đồ thị",
        PaneProcesses => "Tiến trình",
        PaneFiles => "Tệp",
        AddPanel => "Thêm panel",
        Layout => "Bố cục:",
        DragHint => "Kéo tab để chia, di chuyển hoặc tách panel; dùng + để thêm",
        PaneFindings => "Phát hiện",
        PaneAi => "Phân tích AI",
        PaneBridge => "Cầu nối AI (MCP)",
        BridgeAllow => "Cho phép tác tử AI đọc dữ liệu đĩa (cầu nối MCP)",
        BridgeWarning => "Cảnh báo: mọi tiến trình của tài khoản Windows của bạn, kể cả tác tử AI, đều đọc được những gì mục này cho phép. Tên tệp được ẩn theo mặc định.",
        BridgePaths => "Tên tệp mà tác tử được thấy:",
        BridgePathNone => "Không (ẩn)",
        BridgePathExt => "Chỉ phần mở rộng (C:\\*.ext)",
        BridgePathFull => "Đường dẫn đầy đủ",
        BridgeFullCaution => "Đường dẫn đầy đủ cho thấy bạn làm gì trên máy này.",
        BridgeProcNames => "Chia sẻ tên tiến trình",
        BridgeNotSaved => "Không được nhớ: mỗi lần diskwatch khởi động đều tắt lại. Không ghi gì ra đĩa.",
        BridgeStatusOff => "Tắt",
        BridgeStatusRunning => "Đang chạy",
        BridgeClients => "máy khách đang kết nối",
        BridgeStatusError => "Lỗi",
        BridgeErrorHint => "Có thể chương trình khác (hoặc diskwatch khác đã bật cầu nối) đang dùng tên pipe này.",
        NoFindings => "Không phát hiện bất thường",
        SevCritical => "Nghiêm trọng",
        SevWarning => "Cảnh báo",
        SevInfo => "Thông tin",
        MachineWide => "Toàn máy",
        AiKey => "Khóa API:",
        AiKeyHint => "chỉ giữ trong bộ nhớ, không lưu",
        AiUseEnv => "Dùng ANTHROPIC_API_KEY",
        AiEnvMissing => "Chưa đặt ANTHROPIC_API_KEY",
        AiForget => "Xóa khóa",
        AiModel => "Mô hình:",
        AiMaxTokens => "Số token tối đa:",
        AiPrivacy => "Riêng tư: dữ liệu nào rời khỏi máy",
        AiPathsNone => "Không gửi tên file",
        AiPathsExt => "Chỉ ổ đĩa và phần mở rộng",
        AiPathsFull => "Đường dẫn đầy đủ",
        AiProcNames => "Gửi tên process",
        AiConsent => "Tôi hiểu dữ liệu này sẽ được gửi tới Anthropic",
        AiPreview => "Xem trước dữ liệu sẽ gửi",
        AiAnalyze => "Phân tích ngay",
        AiAuto => "Tự động phân tích",
        AiEvery => "mỗi",
        AiMinutes => "phút",
        AiIdle => "Rảnh",
        AiRunning => "Đang chạy...",
        AiLastRun => "Lần chạy cuối",
        AiCopy => "Sao chép",
        AiNeedKey => "Hãy nhập khóa API trước",
        AiNeedConsent => "Hãy đánh dấu ô đồng ý trước",
        AiRateLimited => "Quá sớm sau yêu cầu trước, hãy chờ",
        AiAnswer => "Câu trả lời",
        AiPreviewTitle => "Chính xác dữ liệu sẽ gửi",
        AlertsSwitch => "Cảnh báo",
        FlashTaskbar => "Nháy thanh tác vụ",
        LogAlerts => "Ghi cảnh báo ra file",
        LogAlertsOff => "Không dùng được: chế độ demo không ghi log, hoặc không xác định được thư mục log.",
        DemoStats => "Dữ liệu demo (giả lập)",
        AlertsSection => "Cảnh báo",
        AlertDetails => "Chi tiết",
        AlertDismiss => "Bỏ qua lần này",
        AlertIgnore => "Bỏ qua tiến trình",
        AlertMore => "+{} mục nữa",
        AlertDuration => "đã {} phút",
        AlertTry => "Có thể thử (chỉ là văn bản, diskwatch không bao giờ chạy):",
        AlertCopy => "Sao chép",
        Pause => "Tạm dừng",
        Resume => "Tiếp tục",
        CopyRow => "Sao chép dòng",
        CopyTable => "Sao chép bảng",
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
        PdhError => "PDH 错误",
        AiError => "AI 错误",
        NoRows => "没有匹配筛选条件的行。",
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
        FilterShortcut => "Ctrl+F 聚焦此框，Esc 清除",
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
        PaneFindings => "发现",
        PaneAi => "AI 分析",
        PaneBridge => "AI 桥接 (MCP)",
        BridgeAllow => "允许 AI 代理读取磁盘数据（MCP 桥接）",
        BridgeWarning => "警告：您 Windows 帐户下的所有进程（包括 AI 代理）都能读取此处允许的内容。默认隐藏文件名。",
        BridgePaths => "代理可见的文件名：",
        BridgePathNone => "无（隐藏）",
        BridgePathExt => "仅扩展名 (C:\\*.ext)",
        BridgePathFull => "完整路径",
        BridgeFullCaution => "完整路径会泄露您在此电脑上的操作。",
        BridgeProcNames => "共享进程名称",
        BridgeNotSaved => "不会被记住：每次启动 diskwatch 都会重新关闭。不会向磁盘写入任何内容。",
        BridgeStatusOff => "关闭",
        BridgeStatusRunning => "运行中",
        BridgeClients => "个客户端已连接",
        BridgeStatusError => "错误",
        BridgeErrorHint => "可能有其他程序（或已开启桥接的另一个 diskwatch）正在使用该管道名称。",
        NoFindings => "未检测到异常",
        SevCritical => "严重",
        SevWarning => "警告",
        SevInfo => "信息",
        MachineWide => "整机",
        AiKey => "API 密钥:",
        AiKeyHint => "仅保存在内存中，不会写入磁盘",
        AiUseEnv => "使用 ANTHROPIC_API_KEY",
        AiEnvMissing => "未设置 ANTHROPIC_API_KEY",
        AiForget => "清除密钥",
        AiModel => "模型:",
        AiMaxTokens => "最大令牌数:",
        AiPrivacy => "隐私: 哪些数据会离开本机",
        AiPathsNone => "不发送文件名",
        AiPathsExt => "仅盘符和扩展名",
        AiPathsFull => "完整路径",
        AiProcNames => "发送进程名",
        AiConsent => "我了解这些数据将发送给 Anthropic",
        AiPreview => "预览将发送的内容",
        AiAnalyze => "立即分析",
        AiAuto => "自动分析",
        AiEvery => "每",
        AiMinutes => "分钟",
        AiIdle => "空闲",
        AiRunning => "运行中...",
        AiLastRun => "上次运行",
        AiCopy => "复制",
        AiNeedKey => "请先输入 API 密钥",
        AiNeedConsent => "请先勾选同意框",
        AiRateLimited => "距上次请求太近，请稍候",
        AiAnswer => "回答",
        AiPreviewTitle => "将要发送的完整内容",
        AlertsSwitch => "警报",
        FlashTaskbar => "闪烁任务栏",
        LogAlerts => "将警报写入文件",
        LogAlertsOff => "不可用：演示模式不会写入日志，或无法确定日志文件夹。",
        DemoStats => "演示数据（模拟）",
        AlertsSection => "警报",
        AlertDetails => "详情",
        AlertDismiss => "忽略此次",
        AlertIgnore => "忽略该进程",
        AlertMore => "还有 {} 条",
        AlertDuration => "已持续 {} 分钟",
        AlertTry => "可以尝试（仅文本，diskwatch 不会执行）：",
        AlertCopy => "复制",
        Pause => "暂停",
        Resume => "继续",
        CopyRow => "复制行",
        CopyTable => "复制表格",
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
        PdhError => "PDH エラー",
        AiError => "AI エラー",
        NoRows => "フィルターに一致する行はありません。",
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
        FilterShortcut => "Ctrl+F で入力、Esc でクリア",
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
        PaneFindings => "検出結果",
        PaneAi => "AI 分析",
        PaneBridge => "AI ブリッジ (MCP)",
        BridgeAllow => "AI エージェントによるディスクデータの読み取りを許可 (MCP ブリッジ)",
        BridgeWarning => "警告: AI エージェントを含む、あなたの Windows アカウントのすべてのプロセスが、ここで許可した内容を読み取れます。ファイル名は既定で非表示です。",
        BridgePaths => "エージェントに見せるファイル名:",
        BridgePathNone => "なし (非表示)",
        BridgePathExt => "拡張子のみ (C:\\*.ext)",
        BridgePathFull => "フルパス",
        BridgeFullCaution => "フルパスはこのコンピューターでの操作を明らかにします。",
        BridgeProcNames => "プロセス名を共有",
        BridgeNotSaved => "保存されません: diskwatch の起動ごとに再びオフになります。ディスクには何も書き込みません。",
        BridgeStatusOff => "オフ",
        BridgeStatusRunning => "実行中",
        BridgeClients => "件のクライアントが接続中",
        BridgeStatusError => "エラー",
        BridgeErrorHint => "別のプログラム (またはブリッジを有効にした別の diskwatch) がパイプ名を使用している可能性があります。",
        NoFindings => "異常は検出されませんでした",
        SevCritical => "重大",
        SevWarning => "警告",
        SevInfo => "情報",
        MachineWide => "システム全体",
        AiKey => "APIキー:",
        AiKeyHint => "メモリ内のみ保持し、保存しません",
        AiUseEnv => "ANTHROPIC_API_KEY を使用",
        AiEnvMissing => "ANTHROPIC_API_KEY が設定されていません",
        AiForget => "キーを消去",
        AiModel => "モデル:",
        AiMaxTokens => "最大トークン数:",
        AiPrivacy => "プライバシー: 外部に送信されるデータ",
        AiPathsNone => "ファイル名を送らない",
        AiPathsExt => "ドライブと拡張子のみ",
        AiPathsFull => "フルパス",
        AiProcNames => "プロセス名を送る",
        AiConsent => "このデータが Anthropic に送信されることを理解しました",
        AiPreview => "送信内容をプレビュー",
        AiAnalyze => "今すぐ分析",
        AiAuto => "自動分析",
        AiEvery => "間隔",
        AiMinutes => "分",
        AiIdle => "待機中",
        AiRunning => "実行中...",
        AiLastRun => "前回の実行",
        AiCopy => "コピー",
        AiNeedKey => "先にAPIキーを入力してください",
        AiNeedConsent => "先に同意にチェックしてください",
        AiRateLimited => "前回のリクエストから間もないため、お待ちください",
        AiAnswer => "回答",
        AiPreviewTitle => "送信される内容そのもの",
        AlertsSwitch => "アラート",
        FlashTaskbar => "タスクバーを点滅",
        LogAlerts => "アラートをファイルに記録",
        LogAlertsOff => "利用できません: デモモードではログを書き込まないか、ログフォルダーを特定できません。",
        DemoStats => "デモデータ（合成）",
        AlertsSection => "アラート",
        AlertDetails => "詳細",
        AlertDismiss => "今回は無視",
        AlertIgnore => "プロセスを無視",
        AlertMore => "他 {} 件",
        AlertDuration => "{} 分間継続",
        AlertTry => "試せること（テキストのみ。diskwatch は実行しません）：",
        AlertCopy => "コピー",
        Pause => "一時停止",
        Resume => "再開",
        CopyRow => "行をコピー",
        CopyTable => "表をコピー",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_titles_follow_the_language() {
        assert_eq!(disk_title(Lang::En, 1, "D:"), "Disk 1  D:");
        assert_eq!(disk_title(Lang::Vi, 1, "D:"), "Ổ đĩa 1  D:");
        assert_eq!(disk_title(Lang::Zh, 2, ""), "磁盘 2");
        assert_eq!(disk_title(Lang::Ja, 3, "E:"), "ディスク 3  E:");
    }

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
    fn codes_round_trip_through_parse() {
        for lang in Lang::ALL {
            assert_eq!(Lang::parse(lang.code()), Some(lang));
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

    #[test]
    fn etw_stats_line_is_translated() {
        assert_eq!(
            etw_stats(Lang::En, None, 2, 3, 4),
            "lost by ETW: ?   dropped: 2   unnamed: 3   unmapped: 4"
        );
        assert_eq!(
            etw_stats(Lang::Vi, Some(1), 2, 3, 4),
            "ETW làm mất: 1   bỏ qua: 2   chưa có tên: 3   chưa gán ổ: 4"
        );
        assert_eq!(
            etw_stats(Lang::Zh, Some(1), 2, 3, 4),
            "ETW 丢失：1   丢弃：2   无名称：3   未映射：4"
        );
        assert_eq!(
            etw_stats(Lang::Ja, Some(1), 2, 3, 4),
            "ETW 損失：1   破棄：2   名前なし：3   未割り当て：4"
        );
    }
}
