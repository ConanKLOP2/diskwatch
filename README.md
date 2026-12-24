# diskwatch

Công cụ Windows viết bằng Rust: giống Resource Monitor (tab Disk) nhưng **tách theo từng ổ đĩa vật lý và từng ổ đĩa logic**, không gộp chung một bảng. Với mỗi ổ, diskwatch cho biết process nào và file nào đang đọc/ghi, và file nào dùng băng thông nhiều nhất.

**Mục lục:** [Cài đặt](#cài-đặt) · [Bắt đầu nhanh](#bắt-đầu-nhanh) · [Dòng lệnh](#dòng-lệnh) · [Giao diện đồ họa](#giao-diện-đồ-họa) · [Cảnh báo](#cảnh-báo-khi-có-chuyện-bất-thường-kéo-dài) · [Cách đo](#cách-đo) · [MCP](#cho-ai-agent-dùng-mcp) · [Phân tích AI](#phân-tích-bằng-ai-ngay-trong-ứng-dụng) · [Quyền riêng tư](#quyền-riêng-tư) · [Giới hạn](#giới-hạn-nói-thẳng)

## Cài đặt

Tải `diskwatch-<phiên bản>-x86_64-windows.zip` ở trang Releases, giải nén, kiểm tra SHA-256 với file `.sha256`. Hoặc tự build: `cargo build --release -p diskwatch -p diskwatch-gui`.

## Bắt đầu nhanh

Số liệu tổng theo ổ không cần quyền admin. Theo dõi process và file cần **quyền Administrator** (ETW của kernel).

```
diskwatch disks          # tổng theo ổ, kèm ổ logic (không cần admin)
diskwatch tui            # giao diện trong terminal, mỗi ổ một tab (Administrator)
diskwatch-gui            # giao diện đồ họa
diskwatch-gui --demo     # dữ liệu giả, không cần Administrator
```

## Dòng lệnh

```
diskwatch top --by file --interval 1s           # mỗi ổ một khối
diskwatch top --disk 1 --by process --sort iops
diskwatch top --active-only --cumulative -d 2s -n 30   # tổng từ lúc bắt đầu, ẩn hàng không có I/O
diskwatch export --format csv --seconds 30      # in ra màn hình
diskwatch export --format json --seconds 30 --output out.json
diskwatch export --disk 1 --seconds 30          # chỉ một ổ (mặc định: mọi ổ)
diskwatch export --summary --seconds 30         # chỉ tổng cuối đợt, không có lịch sử từng giây
diskwatch export --include-paths --seconds 30   # kèm các hàng file với đường dẫn đầy đủ (mặc định: không xuất tên file)
diskwatch run -- cargo build                    # đo I/O của một lệnh; lệnh chạy với quyền Administrator
diskwatch compare truoc.json sau.json           # chênh lệch giữa hai bản export JSON
diskwatch watch --preset low-free-space,long-queue,busy-disk   # cảnh báo theo mẫu (mặc định tắt)
diskwatch watch --warn-mib-s 5 --crit-mib-s 50 --repeat-read-mib 512   # tự chọn ngưỡng (mặc định 2 / 20 MB/s, 256 MB; profile nvme: 20 / 100 MB/s)
```

Các lệnh khác: `diskwatch mcp` (xem [MCP](#cho-ai-agent-dùng-mcp)), `diskwatch update` (xem [Cập nhật](#cập-nhật-từ-thư-mục-build)), `diskwatch version`. Cờ chung cho mọi lệnh: `--no-error-log`, `--no-name-rundown`. `diskwatch <lệnh> --help` liệt kê đầy đủ.

### `top` và `tui`

Tuỳ chọn của `diskwatch top`:

| Cờ | Ý nghĩa (mặc định) |
|---|---|
| `--disk <số>`, `--volume <chữ ổ>` | chỉ một ổ vật lý / một ổ logic như `C:` (mọi ổ) |
| `--by file\|process`, `--sort bytes\|iops` | loại hàng và cách xếp (`file`, `bytes`) |
| `--level file\|disk` | đếm mọi thao tác file, hay chỉ I/O chạm đĩa thật (`file`; xem [Cách đo](#cách-đo)) |
| `-d`, `--interval <thời gian>` | chu kỳ làm mới, ví dụ `500ms`, `1s`, `2m` (`1s`) |
| `--window <giây>` | cửa sổ lấy trung bình (5) |
| `--count <số>` | số dòng mỗi ổ (10) |
| `-n`, `--iterations <N>` | dừng sau N lần làm mới; 0 = đến khi Ctrl+C (0) |
| `--active-only`, `--cumulative` | xem dưới |
| `--reconcile`, `--disk-io` | dòng đối chiếu file / đĩa, xem [Cách đo](#cách-đo) |
| `--filter`, `--process`, `--path` | xem [Lọc](#lọc) |

`top` in từng khối nối tiếp nhau, không xoá màn hình, nên dùng được như lệnh chạy theo đợt. `--active-only` ẩn ổ đĩa, ổ logic và hàng không có I/O trong **3 giây gần nhất**, dù cửa sổ trung bình dài hơn (cùng định nghĩa với công tắc "Chỉ mục đang hoạt động" của giao diện đồ họa). `--cumulative` đổi tốc độ thành **tổng từ lúc bắt đầu** (byte và số thao tác); đi cùng `--active-only` thì giữ số tổng nhưng chỉ hiện hàng có I/O trong 3 giây gần nhất. Bộ nhớ có giới hạn: tối đa 20.000 process và 20.000 cặp file/process cho mỗi ổ, vượt quá thì mục nhỏ nhất gộp vào `<other>` (không mất byte nào, có dòng nhắc), bộ đếm dừng ở giá trị lớn nhất chứ không tràn.

Phím trong `diskwatch tui`: ←/→ hoặc Tab đổi ổ, `f` / `p` xem file / process, `s` đổi cách xếp, `+` / `-` đổi cửa sổ trung bình, `/` lọc (`c` xoá bộ lọc), `Space` tạm dừng/tiếp tục (hiện `[PAUSED]`), `q` hoặc Esc thoát. `--active-only` (phím `a` bật/tắt; tab của ổ đang chọn không bị ẩn) và `--cumulative` (phím `t` đổi giữa tốc độ và tổng, chỉ có khi chạy với cờ này) dùng như ở `top`.

### `export`

Thu trong `--seconds` giây (mặc định 10) rồi in `--format json` (mặc định) hoặc `csv`; `--top <số>` hàng mỗi ổ và mỗi loại (20), `--sort bytes|iops`, `--disk`, `--volume`, `--summary`, `--include-paths`, `--output <file>` (không ghi đè file đã có, trừ khi thêm `--force`) và các cờ [Lọc](#lọc). Ctrl+C kết thúc sớm, phần đã thu vẫn được xuất.

### `run`: đo một lệnh

`diskwatch run -- <lệnh> [tham số]` cần terminal Administrator; thiếu quyền thì báo lỗi và **không chạy lệnh**.

**Cảnh báo: lệnh được đo và mọi process con cháu của nó chạy với quyền Administrator** (thừa hưởng nguyên token của diskwatch; chưa có chế độ hạ quyền). Ví dụ với `diskwatch run -- cargo build`, `build.rs` và proc-macro của bên thứ ba cũng chạy bằng quyền admin, và file build ra được tạo trong phiên đó; chỉ chạy lệnh mà bạn tin tưởng.

- Trước khi chạy, diskwatch in một dòng cảnh báo kèm đường dẫn chương trình ra stderr.
- Tên trần (`git`, `ping`) được tìm trong System32 rồi đến các thư mục tuyệt đối của `PATH` (tự thêm `.exe` nếu không có phần mở rộng), **không** tự tìm trong thư mục chứa diskwatch.exe hay thư mục hiện tại; muốn chạy chương trình ở đó thì ghi đường dẫn. Mọi thư mục tuyệt đối trong `PATH` đều được tìm, kể cả thư mục ghi được mà không cần quyền admin, nên hãy kiểm tra đường dẫn trong dòng cảnh báo hoặc ghi sẵn đường dẫn đầy đủ.
- Lệnh được chạy trực tiếp, không qua shell (file `.bat`/`.cmd` bị từ chối; muốn chạy thì tự gọi `diskwatch run -- cmd /c file.bat`).
- diskwatch cộng I/O mức file của lệnh và mọi process con cháu (theo dõi bằng Windows job object, có tính đến việc PID bị dùng lại), đợi thêm 3 giây sau khi lệnh thoát cho sự kiện còn trong bộ đệm ETW, rồi in tóm tắt ra stderr (`--count N` số dòng mỗi bảng, mặc định 10, tối đa 1000, 0 = chỉ tổng).
- Mã thoát là mã của lệnh (127 nếu không khởi động được). Ctrl+C một lần đến cả lệnh; lần thứ hai thì diskwatch thôi chờ (mã 130), không giết lệnh. Ctrl+C khi diskwatch còn đang khởi động tracing thì lệnh **không được chạy** (mã 130).
- Không được tính: process tách khỏi job (breakaway), process do dịch vụ / WMI / Task Scheduler khởi động hộ, và ghi trễ do tiến trình System thực hiện. Sự kiện được gắn giờ lúc ETW giao tới, nên PID bị process khác dùng lại ngay trong vài giây có thể bị tính nhầm.

### `compare`: so hai bản export

`diskwatch compare a.json b.json` so hai file JSON của `diskwatch export` (hoặc "Export history..." của giao diện): chênh lệch B − A theo ổ đĩa, ổ logic, process (gộp theo tên) và, chỉ khi **cả hai** file có đường dẫn (`--include-paths`), theo file. `--count N` (mặc định 20 dòng mỗi phần, thay đổi lớn nhất trước), `--per-second` so tốc độ khi hai bản dài ngắn khác nhau. Hàng chỉ có ở một bản có thể chỉ vì nằm dưới `--top` của bản kia. File đầu vào tối đa 64 MB, lồng tối đa 16 cấp, sai định dạng thì báo chỗ sai và thoát mã 1; không đọc CSV hay UTF-16 (dùng `--output` thay vì `>` của PowerShell). Không ghi gì ra đĩa.

### `watch`: cảnh báo trên dòng lệnh

In từng cảnh báo mới ra màn hình ([các loại cảnh báo](#cảnh-báo-khi-có-chuyện-bất-thường-kéo-dài)).

- `--duration <giây>` (0 = chạy đến khi Ctrl+C), `--min-severity info|warning|critical` (chỉ lọc phần in ra màn hình).
- `--log <file>`: ghi thêm mỗi cảnh báo mới vào file JSON Lines (mặc định `%LOCALAPPDATA%\diskwatch\alerts.jsonl`); `--no-log` tắt; `--log-paths` ghi cả đường dẫn file (mặc định không ghi tên file).
- `--profile auto|standard|nvme` (mặc định `auto`, xem [Hồ sơ ngưỡng](#hồ-sơ-ngưỡng-profile)); `--warn-mib-s`, `--crit-mib-s`, `--repeat-read-mib` ghi đè giá trị của profile (và vẫn được kiểm tra với mức còn lại, ví dụ `--warn-mib-s` không được cao hơn mức critical của profile).

**Cảnh báo theo mẫu (`--preset`)**, mặc định tắt; `diskwatch watch --list-presets` liệt kê:

| Mẫu | Ngưỡng cảnh báo / nghiêm trọng |
|---|---|
| `low-free-space` | ổ logic còn dưới 10% / 5% trống |
| `long-queue` | độ dài hàng đợi từ 4 / 16 (NVMe 8 / 32) |
| `busy-disk` | bận từ 90% / 98% thời gian |

`long-queue` và `busy-disk` cần vượt ngưỡng trong 80% số mẫu của 60 giây gần nhất (`--sustain-secs 10..3600`). `--min-free-percent`, `--queue-length`, `--busy-percent` ghi đè ngưỡng của mẫu (và tự bật mẫu tương ứng). Số liệu lấy từ bộ đếm hiệu năng, cảnh báo đi chung màn hình và log cảnh báo với watchdog; `watch` vẫn cần Administrator.

### Lọc

Một cú pháp chung cho dòng lệnh (`top`, `export`), ô lọc của GUI, ô `/` của TUI và công cụ MCP:

- `pid=1234`, `pname=chrome.exe` (khớp chính xác), `pname~chrome` hoặc `path~cache` (chứa); không phân biệt hoa thường.
- Điều kiện khác khóa phải khớp hết (AND); lặp lại một khóa thì khớp một trong các giá trị (OR), ví dụ `pname=a.exe pname=b.exe path~cache`.
- Chữ thường (`chrome`) khớp tên process hoặc đường dẫn; nhiều chữ thường phải cùng có mặt; đặt chữ có dấu cách trong dấu nháy kép (`"program files"`). Không có regex.
- Tối đa 16 điều kiện, 8192 byte cho cả câu lọc và 4096 byte cho mỗi giá trị (**Filter by this file** trên đường dẫn dài hơn giữ phần cuối của đường dẫn).
- Điều kiện sai (ví dụ `size~5`, `pid=abc`) báo lỗi nêu rõ điều kiện nào (dòng lệnh thoát mã 2; GUI và TUI hiện dòng gợi ý nhỏ và không lọc gì). Điều kiện `path` không áp dụng cho bảng process (không có đường dẫn).
- Trên dòng lệnh: `--filter "..."`; `--process <chữ>` và `--path <chữ>` là chữ nguyên văn (không phải cú pháp), kết hợp với `--filter` bằng AND.

## Giao diện đồ họa

```
diskwatch-gui                    # ngôn ngữ mặc định: English
diskwatch-gui --lang vi          # en, vi, zh, ja (cũng đổi được trong cửa sổ)
diskwatch-gui --tabs             # bố cục ban đầu: các ổ là tab (mặc định: mỗi ổ một cột)
diskwatch-gui --monitor          # bố cục kiểu Resource Monitor: bảng bên trái, đồ thị các ổ bên phải
diskwatch-gui --open-window 1    # mở ổ 1 ở cửa sổ riêng
diskwatch-gui --demo             # dữ liệu giả, không cần Administrator
```

Cờ khác: `--profile auto|standard|nvme` (giá trị sai thoát mã 2), `--disk-io`, `--connect-collector`, `--no-error-log`, `--no-name-rundown`.

Không có quyền Administrator thì cửa sổ vẫn hiện số liệu theo ổ (đồ thị, hàng đợi, phản hồi) và có nút **Restart as Administrator** để thu thêm process/file.

### Bố cục, thanh công cụ và Cài đặt

- Mỗi ổ một panel. Kéo tab để chia đôi, di chuyển, gộp nhóm hoặc thả ra thành cửa sổ nổi; nút `+` thêm panel (Lưu trữ, cảnh báo, AI, cầu nối, hoặc cả ổ / đồ thị / process / file của bất kỳ ổ nào); ba nút **Layout** áp dụng bố cục mẫu; mỗi ổ còn mở được ở cửa sổ hệ điều hành riêng. **Restore layout** áp lại bố cục đang dùng (đổi màu khi bạn đã đóng hoặc đổi panel); khi đổi bố cục thay cho bố cục tự sắp xếp thì có dải **Undo** vài giây. Cách bạn tự sắp xếp panel không được lưu ra đĩa.
- Thanh công cụ: bố cục mẫu, Restore layout, **Freeze display**, cửa sổ trung bình (5/10/30/60 giây), **AI analysis**, **AI bridge (MCP)**, nút bánh răng và chấm trạng thái ETW (lỗi thì hiện thành chữ).
- **Freeze display / Unfreeze display** chỉ đóng băng phần hiển thị (bảng, đồ thị, danh sách cảnh báo). Giám sát, danh sách cảnh báo đã kết thúc, log cảnh báo và nháy thanh tác vụ vẫn chạy. Thanh công cụ ghi giờ đóng băng và số cảnh báo mới từ đó.
- **Cài đặt** (nút bánh răng, có chấm vàng khi đang ẩn cảnh báo) trượt vào từ bên phải; đóng bằng **Xong**, Esc hoặc bấm ra ngoài; dùng được bằng bàn phím (Tab, Shift+Tab, Space/Enter). Các nhóm:
  - **Hiển thị**: ngôn ngữ, giao diện Hệ thống/Sáng/Tối, đơn vị trong bảng (**Trong ô** (mặc định) / **MB** trên tên cột / **Theo cột**), cùng thang đo cho mọi ổ (mặc định tắt), hiện gợi ý, **mức đo** (xem [Cách đo](#cách-đo)) và [cập nhật từ thư mục build](#cập-nhật-từ-thư-mục-build).
  - **Cảnh báo** (hiện cảnh báo, nháy thanh tác vụ, ghi cảnh báo ra tệp) và **ngưỡng cảnh báo**.
  - **Riêng tư và lưu trữ** (Ghi nhớ cài đặt, mở thư mục), **Xuất dữ liệu**, **Giới thiệu** (phiên bản, commit, giờ biên dịch, giờ bắt đầu chạy, nút Sao chép).

### Bảng, đồ thị và bàn phím

- Đầu bảng mỗi ổ gồm hai dòng: tên ổ cùng Read / Write / Active / Queue / Response và nút mở cửa sổ riêng; một dòng nhỏ đối chiếu file / đĩa. Ổ có nhiều ổ logic (C:, D:) có ô chọn **Ổ logic** để tách bảng theo từng ổ.
- Cửa sổ co giãn: đường dẫn bị cắt ở giữa để thấy tên file và đuôi (đủ đường dẫn trong tooltip); bảng hẹp giữ Tên + Đọc + Ghi, các cột bị ẩn nằm trong tooltip của dòng.
- Khi bảng trống, panel nói rõ lý do (đang khởi động, chưa có quyền Administrator kèm nút UAC, ETW lỗi kèm lời khuyên và cho chép nguyên văn lỗi, đang đóng băng, hoặc ổ không có hoạt động). Số liệu theo ổ vẫn chạy khi ETW lỗi.
- **Chọn dòng**: bấm một dòng process hoặc file (bấm lần nữa hoặc Esc để bỏ chọn); các dòng liên quan được tô nhạt. Dòng được chọn nhớ theo tiến trình (PID và tên) hoặc file (đường dẫn và PID), nên giữ nguyên khi đổi cách xếp, cập nhật hay tạm bị lọc.
- **Menu chuột phải** (hoặc Shift+F10; phím Menu chưa dùng được): **Filter by this process / file**; **Hide all <tên> from both tables of this disk** (mọi PID, chỉ trên ổ này, không ảnh hưởng cảnh báo; bấm nhãn phía trên bảng để hiện lại); sao chép tên / PID / đường dẫn / dòng / bảng (TSV, bảng tối đa 500 dòng); **Ignore alerts for all <tên> (every disk)**; **Open containing folder** (chỉ file trên ổ cục bộ); **Go to process**. Các thao tác này không ghi gì ra đĩa.
- **Phím tắt**: Up/Down chuyển dòng, Ctrl+C sao chép dòng, Ctrl+G từ dòng file đến process của nó, Ctrl+F vào ô lọc của panel dùng gần nhất, Esc xoá ô lọc hoặc bỏ chọn.
- **Ổ nào đang bận, và cái gì truy cập nó** (D134-D136): công tắc **Đánh dấu ổ đang bận** (Settings, mặc định tắt) tô màu và thêm `!` / `!!` sau Active, Queue, Response khi chạm ngưỡng cảnh báo của profile đang dùng, cả ở bảng Storage, đầu bảng mỗi ổ và tiêu đề tab của ổ. Hàng tiêu đề bảng có thêm **Tất cả / Đọc / Ghi** (chỉ giữ dòng có đọc hoặc có ghi). Thanh dưới tiêu đề bảng hiện **đường dẫn đầy đủ** của dòng đang chọn (không cắt, cuộn ngang khi dài) kèm **Copy** và **Open in Explorer**; với dòng process là đường dẫn chương trình. Thanh này bật mặc định, tắt trong Settings (**Hiện đường dẫn đầy đủ của hàng đang chọn**).
- **Thời gian trên đồ thị**: 30 giây / 60 giây / 2 phút (mặc định) / 5 phút, chọn bằng nút, lăn chuột, hoặc `+` / `-` / `0` khi đồ thị đang được chọn (`0` hoặc nhấp đúp về 2 phút). Đồ thị hẹp lấy giá trị cao nhất của các giây mỗi cột nên không mất đỉnh. Mức 5 phút chỉ giữ thêm tốc độ theo ổ, không giữ lâu hơn tên process hay file.
- **Chỉ mục đang hoạt động** (dòng có I/O trong 3 giây gần nhất) và **Cộng dồn từ đầu** (tổng byte và số lượt I/O thay cho tốc độ, gồm cả tối đa 2 phút còn giữ), **đều mặc định tắt**. Cộng dồn chỉ đếm trong bộ nhớ, tắt là bỏ, có nút **Đếm lại từ đầu**; tối đa 2000 tiến trình và 5000 cặp file mỗi ổ, quá thì gộp vào `<other>`; nếu chương trình không cập nhật quá 2 phút, phần không đếm được được ghi rõ. Hai công tắc và khoảng thời gian đồ thị chỉ được nhớ khi bật **Ghi nhớ cài đặt**; số tổng không bao giờ ghi ra đĩa.
- **Đổi chiều cao**: kéo thanh dưới đồ thị, bảng process hoặc bảng file để dời đường ngăn với phần kế tiếp (tổng chiều cao giữ nguyên; bảng giữ ít nhất hai dòng, đồ thị 60 px). Khi thanh có focus: Lên/Xuống đổi 12 px (Shift: 48 px). Bấm đúp, Home hoặc Enter đặt lại tất cả; bấm phải ra **Vừa nội dung** và **Đặt lại chiều cao**. Chiều cao theo từng ổ chỉ giữ trong bộ nhớ, trừ khi bật Ghi nhớ cài đặt.

### Xuất lịch sử

Cài đặt > **Xuất dữ liệu** > **Export history...** ghi lịch sử đang giữ trong bộ nhớ (hai phút gần nhất, mọi ổ) ra CSV hoặc JSON. Hàng process và file tối đa 200 hàng lớn nhất theo byte mỗi loại trên mỗi ổ; tổng của ổ và lịch sử từng giây vẫn đủ. Bạn gõ đường dẫn đầy đủ của file mới (ví dụ `C:\...`, đuôi `.csv` hoặc `.json` đúng định dạng đã chọn). Không bao giờ tự ghi; file đã có chỉ bị thay khi bạn bật **Replace the existing file** cho đúng đường dẫn đó. Mặc định kết quả không có đường dẫn file (tên process vẫn có); chỉ khi bật **Include file paths** mới có các hàng file.

### Ghi nhớ cài đặt

**Mặc định bật** (bản demo không bao giờ ghi). Tệp `%LOCALAPPDATA%\diskwatch\settings.json` chứa số phiên bản và các lựa chọn giao diện (ngôn ngữ, giao diện sáng/tối, đơn vị, mức đo, ngưỡng cảnh báo, cửa sổ trung bình, các công tắc, khoảng thời gian đồ thị, chiều cao các phần, bề rộng cột, bố cục mẫu, thư mục cập nhật), **không bao giờ** có tên process, đường dẫn file, cảnh báo hay bộ lọc (đường dẫn duy nhất là thư mục cập nhật bạn tự gõ).

- Chỉ ghi khi có thay đổi (gộp trong khoảng nửa giây), qua tệp tạm rồi đổi tên.
- Tắt công tắc là xoá tệp ngay và để lại tệp rỗng `settings.off` để lần sau không tự bật lại.
- Khi đọc: giới hạn 64 KiB, trường lạ bị bỏ qua, giá trị sai quay về mặc định từng trường, không làm ứng dụng lỗi.
- Cờ `--lang`, `--profile`, `--tabs`, `--monitor` luôn thắng tệp trong lần chạy đó và không ghi đè giá trị trong tệp cho tới khi bạn tự đổi.
- Log cảnh báo `alerts.jsonl` (công tắc "Ghi cảnh báo ra tệp") và log lỗi `errors.jsonl` (`--no-error-log`) là các tệp riêng, không phụ thuộc công tắc này.

### Cập nhật từ thư mục build

Trong Cài đặt gõ thư mục có `diskwatch.exe` và `diskwatch-gui.exe` mới (để trống = tắt, mặc định). Cứ 30 giây app xem thư mục đó; có bản mới hơn thì thanh trạng thái báo, bấm **Cài bản mới...** rồi xác nhận một lần: app đóng, trình cài kiểm SHA-256 đúng các tệp đã thấy, thay tệp (giữ bản cũ thành `.old`) và mở lại. Không tải gì từ mạng.

Dòng lệnh: `diskwatch update --from <thư mục>` để xem, thêm `--install --approve tên=sha256` (lặp lại cho mỗi file) để cài; cần quyền ghi vào thư mục cài đặt.

### Trình trợ giúp quản trị nhỏ (tự chọn)

Thay vì chạy cả ứng dụng bằng quyền Administrator, có thể giữ giao diện ở quyền thường và chỉ chạy một tiến trình nhỏ bằng quyền Administrator để thu ETW:

```
diskwatch-gui --connect-collector     # hoặc nút "Collect with a small administrator helper"
diskwatch tui --connect-collector     # cần terminal tương tác
```

**Đánh đổi (đọc trước khi dùng):** khi trình trợ giúp đang chạy, tên tiến trình và đường dẫn file của **mọi người dùng và của chính Windows** nằm trong một chương trình quyền thường, nên mọi chương trình bạn chạy đều có thể đọc được (bộ nhớ, giao diện trợ năng, console, mã tiêm vào). Chỉ chấp nhận hộp thoại UAC mà bạn vừa tự yêu cầu. Nếu thư mục chương trình ghi được mà không cần quyền admin (bản zip giải nén), ai thay được `diskwatch.exe` sẽ chạy được mã khi bạn chấp nhận UAC (giống "Restart as Administrator").

- Windows hỏi quyền (UAC) cho `diskwatch.exe` nằm **cùng thư mục** (ổ đĩa cục bộ); cửa sổ console của nó được thu nhỏ, chỉ in trạng thái, đóng cửa sổ đó là dừng.
- Nó chỉ phục vụ đúng chương trình đã khởi động nó, không ghi file nào, không chạy chương trình nào, và thoát khi chương trình đó đóng. Không có dịch vụ, tự khởi động hay lịch tác vụ. Máy ngủ hoặc ngủ đông không làm nó tự thoát.
- Khi mất kết nối, giao diện nói lý do và có nút khởi động lại (hỏi UAC lại, lịch sử bắt đầu lại từ đầu). Bảng process/file trống dần sau tối đa một cửa sổ trung bình, báo cáo và phân tích AI bỏ các dòng process/file ngay; chỉ lịch sử trong bộ nhớ (xuất được, tới khi quá hạn) và số cộng dồn (nếu đã bật) còn giữ.
- Dữ liệu đến trễ nên cảnh báo được xét chậm thêm 3 giây; dòng đến trễ hơn (khi tồn đọng hoặc sau khi máy ngủ) được đếm và báo vì watchdog và số cộng dồn có thể đã bỏ sót.
- Ở chế độ này cầu nối MCP bị tắt, không có `--disk-io` (và không dùng cùng `--demo`), và cảnh báo "đọc lặp lại" không áp dụng cho file bạn không có quyền xem.
- **Không hỗ trợ:** nhập mật khẩu của một quản trị viên khác ở hộp thoại UAC, và "Administrator protection" của Windows 11. Phần chạy thật qua UAC **chưa được kiểm chứng trên máy thật** (các giới hạn chưa giải quyết ở D75 (10) trong `docs/DECISIONS.md`). Chi tiết: `docs/SECURITY.md`.

## Cảnh báo khi có chuyện bất thường kéo dài

diskwatch theo dõi 5 phút gần nhất (watchdog) và cảnh báo. Cần quyền Administrator vì dùng dữ liệu process và file.

- **Dùng ổ đĩa liên tục** (`sustained_io`): trung bình từ 2 MB/s (Warning) hoặc 20 MB/s (Critical), hoạt động ít nhất 80% thời gian.
- **Đọc lặp lại một file** (`repeated_read`): từ 256 MB, và khi biết kích thước file thì từ 10 lần kích thước đó; khi chưa biết kích thước (sau 3 giây chờ) thì phải đọc từ 1 GB (4 lần ngưỡng).
- Không báo trong 1 phút đầu; tự hết khi tình trạng chấm dứt; không báo lặp từng giây.
- `svchost.exe` được gắn tên dịch vụ nó đang chạy, ví dụ `svchost.exe (camsvc)`.
- Mỗi cảnh báo có **gợi ý bằng chữ** (ví dụ `Restart-Service camsvc` chạy trong PowerShell Administrator) kèm nút Copy. **diskwatch không bao giờ tự chạy lệnh nào.**

Hiện ở: dải cảnh báo của giao diện (có thể nháy thanh tác vụ, tắt được), tab **Cảnh báo & phân tích**, lệnh `diskwatch watch`, và công cụ MCP `get_alerts`.

Cảnh báo `sustained_io` giữ kèm tối đa 10 file mà tiến trình đọc/ghi nhiều nhất trước lúc cảnh báo (danh sách có thể thiếu), và watchdog nhớ 20 cảnh báo đã kết thúc; cả hai chỉ trong bộ nhớ. Agent xem qua `get_alerts` (`top_files`, `ended`); đường dẫn theo mức cầu nối cho phép và `--allow-full-paths` (mặc định không hiện tên file).

### Thẻ cảnh báo trong giao diện

- Tab **Cảnh báo & phân tích** (Alerts & findings; tiêu đề có số cảnh báo đang hoạt động): mỗi cảnh báo là một thẻ gọn một dòng (mức độ, process, ổ đĩa, con số chính, số file, thời gian), bấm tiêu đề để mở. **Expand all / Compact** mở hoặc gập tất cả; **Expand** cho panel chiếm 75% chiều cao.
- **Hide for 1 h** chỉ ẩn riêng cảnh báo đó (thẻ gộp ghi số cảnh báo bị ảnh hưởng). **Ignore alerts for all <process> (every disk)** bỏ qua mọi process cùng tên trên mọi ổ đến khi chạy lại diskwatch; riêng `svchost.exe` ghi rõ là bỏ qua MỌI dịch vụ trong nó. Sau mỗi lần bấm có dải **Undo** vài giây; process đã bỏ qua nằm ở mục **Ignored processes**, bấm **Watch again** để theo dõi lại.
- **Show this process on Disk N** mở bảng của ổ đó và đặt bộ lọc theo tên process (panel hiện dải nhắc kèm **Clear filter**).
- Cảnh báo Warning/Critical đã hết, đã ẩn hoặc đã Ignore nằm trong **Ended alerts · this session** kèm giờ bắt đầu, kết thúc và **lý do** (tự hết / đã ẩn / đã bỏ qua); tối đa 200, chỉ trong bộ nhớ (bản lưu trên đĩa là `alerts.jsonl`, đường dẫn hiện ngay trong mục này khi đang ghi log). **Clear list in memory** chỉ xoá danh sách trong bộ nhớ; cảnh báo còn trong thời gian ẩn có nút **Show again**.
- Công tắc **Show alerts** chỉ điều khiển phần hiển thị (dải cảnh báo, danh sách, nháy taskbar); giám sát, log và danh sách đã kết thúc vẫn chạy.
- **Copy all** chép mọi cảnh báo và phát hiện thành văn bản (đầu văn bản ghi phiên bản/commit, hồ sơ ngưỡng, giờ chụp); **Copy without file paths** bỏ đường dẫn file, giữ tên process và số liệu.
- Tiêu đề, chi tiết, gợi ý và bản sao theo ngôn ngữ giao diện (cùng các con số; tên process, dịch vụ, file và đơn vị giữ nguyên). CLI, log cảnh báo và MCP dùng tiếng Anh.
- Dòng "No anomalies detected" ghi rõ căn cứ (N giây gần nhất của M ổ) và không bao giờ hiện như kết quả sạch khi chưa có số liệu hoặc khi sự kiện bị mất/chưa có tên.

### Ghi chú thêm trên thẻ (không đổi ngưỡng, mức độ, không ẩn cảnh báo nào)

- **Cờ "phục vụ từ bộ nhớ đệm"**: ETW đếm cả những lần đọc được cache của Windows trả lời, nên "X keeps re-reading F" có thể không tốn gì của đĩa thật. Khi PDH cho biết ổ vật lý đọc ít hơn 50% số byte process đã đọc ở mức file trong cùng thời gian, thẻ thêm dòng "Mostly served from the OS cache: the disk itself read only X of Y in that time"; từ 50% trở lên (70% nếu đang là cờ cache, để không nhấp nháy) thì ghi "May have been read from the disk" (ổ đĩa đếm cả process khác nên chỉ là "có thể"). Không có dữ liệu PDH, hoặc `sustained_io` chủ yếu là ghi, thì không có dòng nào. Cờ cũng hiện thành nhãn ngắn ở dải cảnh báo và tiêu đề thẻ, và có trong Copy, Ended alerts, trường `cache` của `get_alerts` / cầu nối, và trường `cache` cùng hai số byte trong `alerts.jsonl`. `diskwatch watch` in dòng `Cache:` khi biết, nhưng lệnh này không tự lấy mẫu PDH nên hiện không có cờ (GUI và `diskwatch mcp` có).
- **Ghi chú đọc lặp**: nếu file bị sửa hoặc tạo lại sau lần đọc đầu trong cửa sổ, chi tiết nói không chắc mọi lượt đọc cùng một nội dung (không có câu này không có nghĩa là file không đổi). Nếu từ hai process cùng tên trở lên đã đọc file, chi tiết nói có ít nhất bao nhiêu process và số byte là tổng của tất cả. `get_alerts` và cầu nối có trong `params`: `modified_between_reads`, `process_count`.

### Hồ sơ ngưỡng (Profile)

Ngưỡng chuẩn hợp với ổ quay và SSD SATA; trên NVMe chúng báo nhầm các việc bình thường (build, cài đặt).

| | `standard` | `nvme` |
|---|---|---|
| Hàng đợi (cảnh báo / nghiêm trọng) | 4 / 16 | 8 / 32 |
| Độ trễ | 50 / 200 ms | 30 / 100 ms |
| Ghi/đọc liên tục (watchdog) | 2 / 20 MB/s | 20 / 100 MB/s |
| Đột biến tối thiểu | 10 MB/s | 50 MB/s |

`auto` (mặc định) chỉ chọn `nvme` khi **mọi** ổ vật lý đang theo dõi đều được nhận diện là NVMe (không cần admin); máy lẫn lộn hoặc ổ không rõ thì dùng `standard`. Profile áp cho các phát hiện (Findings), phân tích AI và watchdog.

- Dòng lệnh: `--profile` của `watch` và `mcp`, chọn một lần lúc khởi động; `watch` in `profile: nvme (auto)` ra stderr. `get_status` và `find_anomalies` trả thêm `profile`; khi nối vào app qua cầu nối, watchdog là của app.
- GUI: Cài đặt > **Ngưỡng cảnh báo**, đổi được lúc đang chạy (giữ lịch sử đã thu); phần chi tiết giải thích vì sao Auto chọn và liệt kê từng ổ đã nhận diện. Lựa chọn chỉ được nhớ khi bật Ghi nhớ cài đặt. Chế độ `--demo` không nhận diện ổ (Auto = Standard) và giữ ngưỡng nhạy riêng.

## Cách đo

- **Đơn vị** dung lượng và tốc độ (KB, MB, GB, TB, KB/s, MB/s...) tính theo 1024, giống Windows Explorer và Task Manager.
- **Mức file và mức đĩa.** Mức file đếm mọi thao tác trên file, gồm cả lần đọc được cache trả lời. Mức **Ổ cứng** chỉ đếm I/O thật sự chạm đĩa. GUI mặc định **Ổ cứng** (đổi ở Cài đặt > Hiển thị > Mức đo); `top` mặc định `file` (đổi bằng `--level disk`). Ở mức đĩa, file chỉ có tên nếu được mở sau khi diskwatch chạy, và một số hàng có thể không có tên.
  - Mức đĩa lấy sự kiện `DiskIo` của kernel qua một phiên trace hệ thống thứ hai, kèm sự kiện bắt đầu/kết thúc luồng và process để biết ai phát ra I/O (chỉ giữ trong bộ nhớ PID, mã luồng, tên tệp chạy; không đọc dòng lệnh). Khi không biết process, PID là `-` và tên `<unknown>`.
  - Windows chỉ cho tối đa 8 system logger cùng lúc; nếu hết chỗ thì mức file vẫn chạy và giao diện/CLI nói lý do. Nếu bộ đếm hiệu năng thấy đĩa bận mà 15 giây không có sự kiện đĩa nào, GUI cảnh báo phía trên bảng (`top --level disk` in `WARNING`): hãy chuyển sang mức file.
- **Đối chiếu file / đĩa** trên cùng một cửa sổ: **Files** (byte hệ thống file được yêu cầu, từ ETW), **Disk** (byte đĩa vật lý đã di chuyển), **Gap** = Disk − Files (âm: cache đã trả lời hoặc lệch thời điểm; dương: đĩa làm nhiều hơn sự kiện file giải thích được) và **System / not attributable** (byte vật lý không sự kiện file nào giải thích). Dòng luôn ghi nguồn của số Disk: mặc định **lấy mẫu** PDH mỗi giây; với `--disk-io` (**mặc định tắt**, cần Administrator) thì **đo** từng lượt truyền bằng sự kiện `DiskIo`. Với PDH chỉ so các giây đã trọn. Chỉ có khi ETW chạy và đã có dữ liệu; cửa sổ tự cắt theo thời gian thực sự đã thu.
  - Hiển thị: dòng nhỏ trong panel từng ổ (`diskwatch-gui --disk-io`, cờ được giữ khi Restart as Administrator); `top --reconcile [--disk-io]`; `disks --reconcile [--window N] [--disk-io]` (N mặc định 5, thu N+2 giây, cần terminal elevated); trường `reconcile` (chỉ số, không tên) trong MCP `list_disks` / `get_status` và cầu nối (`diskwatch mcp --disk-io` cho phần thu cục bộ).
  - Bộ giải mã `DiskIo` **chưa được kiểm chứng trên máy thật** (mới thử bằng dữ liệu tự dựng theo tài liệu); các bước kiểm tra ở D112 trong `docs/DECISIONS.md`.
- **Mạng, ổ ảo, ổ gộp.** Mỗi sự kiện có tên được xếp vào: ổ cục bộ, mạng (UNC, ổ mạng đã ánh xạ), ảo (RAM disk, thiết bị VHD), ổ rời hoặc không rõ. Phần không gán được cho ổ vật lý được đếm riêng theo loại (số sự kiện, byte) và **không bao giờ cộng vào ổ nào**. `diskwatch disks` ghi loại sau mỗi chữ ổ (`C: local`, `E: removable`) và `spans N disks` khi volume nằm trên nhiều ổ. Khi thu bằng ETW (`disks --reconcile`, `top`, `export`, TUI) có thêm dòng `not attributable: network ...` nếu có; GUI hiện thẻ loại trong bảng Lưu trữ và một thông báo dưới bảng khi có phần không gán được; MCP `list_disks` thêm `kind` (và `spans_disks`) cho mỗi volume, không có đường dẫn. Phân loại chỉ dựa vào dạng đường dẫn, `GetDriveType` và số extent, nên VHD hoặc Storage Spaces một extent vẫn hiện là `local`.
- **Đang chạy bản nào.** `diskwatch --version` in một dòng, ví dụ `diskwatch 0.2.0 (7f63581, built 2026-12-01 07:49)`: phiên bản, commit (`-dirty` nếu build có thay đổi chưa commit, `unknown` nếu không có git) và giờ build (giờ sửa của file `.exe` đang chạy, theo giờ máy bạn). GUI hiện cùng thông tin ở dòng dưới cùng (kèm giờ bắt đầu chạy; bấm để sao chép) và trên tiêu đề cửa sổ; `get_status` trả `build` (`version`, `git`, `built_ms`). Không có đường dẫn hay tên người dùng.

## Cho AI agent dùng (MCP)

`diskwatch mcp` là MCP server chạy qua stdin/stdout (không mở cổng mạng, không gửi gì ra ngoài). Agent (Claude Code, Claude Desktop...) hỏi được ổ nào đang bận, process và file nào đang dùng ổ đó, và các bất thường.

Công cụ: `get_status`, `list_disks`, `disk_history`, `top_processes`, `top_files`, `find_anomalies`, `get_alerts`, `get_update` và `request_update`. Mọi công cụ đều được đánh dấu chỉ đọc, trừ `request_update` (chỉ hỏi người dùng).

### Kết nối

Claude Code:

```
claude mcp add diskwatch -- "C:\Program Files\diskwatch\diskwatch.exe" mcp
```

Claude Desktop và agent khác đọc file cấu hình MCP (Claude Desktop: `%APPDATA%\Claude\claude_desktop_config.json`, sửa xong thoát hẳn rồi mở lại; trong JSON viết hai dấu `\` hoặc dùng `/`):

```
{"mcpServers":{"diskwatch":{"command":"C:\\Program Files\\diskwatch\\diskwatch.exe","args":["mcp"]}}}
```

Đổi đường dẫn nếu cài ở chỗ khác. Panel **AI bridge (MCP)** có hai nút **Sao chép lệnh cho Claude Code** và **Sao chép mục cho Claude Desktop** đặt đúng văn bản trên (với đường dẫn thật của `diskwatch.exe` đang chạy) vào clipboard; diskwatch không đọc hay sửa file cấu hình của agent.

**Gói cài một lần cho Claude Desktop (.mcpb):** `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-mcpb.ps1` tạo `dist\diskwatch-<phiên bản>.mcpb` (file zip, không cần Node); mở bằng Claude Desktop để cài. Gói mang bản `diskwatch.exe` riêng, cập nhật của cửa sổ không đụng tới, nên tạo gói mới sau mỗi bản phát hành. Gói không có cờ riêng tư nào (mặc định an toàn). Chưa thử trên Claude Desktop thật.

**Prompt có sẵn:** `why_is_my_disk_busy` (tham số tùy chọn `disk`), `explain_alerts`, `disk_health_check`; Claude Code liệt kê chúng là `/mcp__diskwatch__<tên>`. Prompt chỉ là đoạn văn cố định bảo agent gọi công cụ nào, không chứa dữ liệu của máy, nên các tùy chọn riêng tư vẫn do công cụ áp dụng.

### Quyền riêng tư và tuỳ chọn

- Mặc định agent chỉ thấy ổ đĩa và đuôi file (`C:\*.mkv`), không thấy tên file (tên process thì có).
- Tên file và tên process có thể được agent gửi tiếp cho dịch vụ AI của nó: chỉ bật các tùy chọn lộ thêm khi bạn chấp nhận điều này.

| Cờ của `diskwatch mcp` | Ý nghĩa |
|---|---|
| `--allow-full-paths` | cho phép đường dẫn đầy đủ (`top_files` trả đầy đủ khi agent không nói gì) |
| `--hide-process-names` | đổi tên process thành `process-1`, `process-2`... |
| `--no-bridge` | không tìm app đang chạy, chỉ thu cục bộ |
| `--profile auto\|standard\|nvme` | ngưỡng cho `find_anomalies` và watchdog cục bộ (`auto`) |
| `--disk-io` | (tắt mặc định, cần Administrator) `reconcile` là số đo thay vì lấy mẫu |
| `--no-error-log` | không ghi log lỗi |

### Process và file: quyền admin hoặc cầu nối

Muốn có process và file thì tiến trình phải chạy bằng quyền Administrator (chạy agent hoặc terminal elevated). Không có quyền thì vẫn có số liệu theo ổ và `get_status` nói rõ lý do.

Cách khác là **cầu nối** tới app đang chạy bằng quyền Administrator: trong giao diện mở panel **AI bridge (MCP)** và tick **Allow AI agents to read disk data**. `diskwatch mcp` tự nối vào app qua named pipe cục bộ.

- **Tắt mặc định** ở mỗi lần mở app, không nhớ lại, không ghi ra đĩa.
- Bạn đặt **mức tối đa** (mặc định không có tên file; có thể chọn đuôi file hoặc đường dẫn đầy đủ; bật/tắt tên process); app áp mức đó lên mọi câu trả lời nên agent không thể vượt.
- Khi bật, mọi tiến trình của cùng tài khoản Windows của bạn (kể cả agent) đọc được những gì mức đó cho phép.

### Câu trả lời

- `top_processes`, `top_files`, `find_anomalies` có tham số `filter` (cú pháp [Lọc](#lọc)). Lọc chạy trên đúng dữ liệu được phép hiện nên không lộ thêm: mức đuôi file thì `path~` chỉ thấy `C:\*.mkv`; mức không có đường dẫn thì `top_files` không trả hàng file nào nên `filter` không đổi gì; tên process bị ẩn thì chỉ khớp `process-N`. `top_processes` và `top_files` chỉ lọc trong các hàng đã xếp đầu theo byte (khoảng 50 mỗi bảng khi thu cục bộ, 20 khi lấy từ app), nên kết quả rỗng không chứng minh là không có hoạt động (câu trả lời kèm `note` nói rõ).
- `find_anomalies` trả thêm `params` cho mỗi phát hiện (con số và tên sau câu chữ tiếng Anh, `kind` là mã phát hiện) để client tự diễn đạt; `--hide-process-names` bỏ tên process.
- **Cập nhật:** khi đã gõ thư mục cập nhật trong Cài đặt, `get_update` cho biết có bản mới hơn không (`off`, `checking`, `none`, `newer`, `error`, kèm tên file, không có đường dẫn) và `request_update` nhờ *người dùng* cài. Nó không cài gì: app mở Cài đặt hỏi và chỉ cài khi bạn bấm **Cài**.

## Phân tích bằng AI ngay trong ứng dụng

- **Phát hiện (Findings)**, trong tab Cảnh báo & phân tích: phát hiện bất thường ngay trên máy (Active time cao, hàng đợi dài, phản hồi chậm, sắp hết dung lượng, đột biến throughput, một process chiếm gần hết lưu lượng, file phản hồi chậm, dữ liệu bị mất). Không dùng mạng. Ô **Lưu nhật ký** (mặc định tắt) giữ mọi phát hiện đã xuất hiện kèm giờ bắt đầu, kết thúc và ghi vào `%LOCALAPPDATA%\diskwatch\findings.jsonl` (không có tên file).
- **AI analysis** (nút trên thanh công cụ hoặc `+`): gửi báo cáo tóm tắt cho API của Anthropic để đánh giá toàn diện. **Tắt mặc định, chỉ chạy khi bạn tick đồng ý và bấm "Analyze now"** (hoặc bật tự động, tối thiểu 5 phút một lần). Khóa API chỉ nằm trong bộ nhớ (nút "Use ANTHROPIC_API_KEY" và "Forget key"), không ghi ra đĩa. Mặc định không gửi tên file; nút "Preview" hiện đúng nội dung sẽ gửi. Chỉ dùng https. Bạn chịu chi phí gọi API.

Kiểm tra khóa API (không gửi dữ liệu nào của máy bạn, chỉ một báo cáo tự bịa):

```
$env:ANTHROPIC_API_KEY = "sk-ant-..."
cargo run -p diskwatch-ai --example check
```

## Quyền riêng tư

Tên file cho biết bạn đang làm gì, nên dữ liệu chỉ nằm trong bộ nhớ. diskwatch **không ghi gì ra đĩa**, trừ:

| Ghi gì | Khi nào | Cách tắt |
|---|---|---|
| Log cảnh báo `alerts.jsonl`: chỉ cảnh báo mới, có tên process, không có tên file (trừ `watch --log-paths`) | **mặc định bật** | `watch --no-log` hoặc công tắc của GUI |
| Log lỗi `errors.jsonl` (panic, collector lỗi) | **mặc định bật** | `--no-error-log` (CLI và GUI) |
| `settings.json` của GUI: chỉ lựa chọn giao diện, không tên process, đường dẫn file, cảnh báo hay bộ lọc | **mặc định bật** | công tắc Ghi nhớ cài đặt |
| `findings.jsonl`: phát hiện, không có tên file | chỉ khi bật **Lưu nhật ký** | mặc định tắt |
| File export | chỉ khi dùng `--output` hoặc bấm **Export history...** | |

Các log nằm trong `%LOCALAPPDATA%\diskwatch`. `diskwatch update --install` và nút cài bản mới thay các file chương trình khi bạn yêu cầu.

diskwatch không dùng mạng trừ khi bạn tự dùng phân tích AI. Nó luôn dừng/xoá các phiên ETW của mình khi thoát (tên bắt đầu bằng `diskwatch-kernel-file`: một phiên cho sự kiện file, thêm một phiên sự kiện đĩa khi đo mức ổ cứng hoặc dùng `--disk-io`, và một phiên rất ngắn để lấy tên file đang mở); phiên còn sót do sự cố được dọn ở lần chạy sau. Chi tiết: `docs/SECURITY.md`.

## Giới hạn (nói thẳng)

- I/O mức file gồm cả cache; I/O vật lý thì không, nên số theo file có thể lớn hơn số của đĩa. Dòng đối chiếu đặt hai số cạnh nhau.
- File đã mở **trước khi** diskwatch bắt đầu: lúc khởi động diskwatch mở thêm một phiên trace hệ thống ngắn để Windows liệt kê tên các file đang mở (bật mặc định, tắt bằng `--no-name-rundown`). File vẫn chưa có tên thì không được tính vào ổ và hiện ở dòng trạng thái (`unnamed`), kèm số liệu chẩn đoán trên dòng thống kê CLI và báo cáo sao chép từ GUI.
- Volume trải trên nhiều ổ (Storage Spaces, RAID động) được gán cho ổ của extent đầu tiên, nên số của ổ đó chỉ gần đúng.
- ETW có thể mất event khi tải rất nặng; số event mất hiện ở dòng trạng thái.
- Tên process lấy theo PID tại lần đầu thấy; PID bị tái sử dụng có thể hiện tên cũ.

Chi tiết thiết kế: `docs/DESIGN.md`; quyết định: `docs/DECISIONS.md`.

## Giấy phép

Bản quyền thuộc về chủ sở hữu, bảo lưu mọi quyền (All Rights Reserved), xem file `LICENSE`. Không được sao chép, sửa đổi hay phân phối nếu chưa có sự cho phép bằng văn bản.
