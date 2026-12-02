# diskwatch

Công cụ Windows viết bằng Rust: giống Resource Monitor (tab Disk) nhưng **tách theo từng ổ đĩa vật lý và từng ổ đĩa logic**, không gộp chung một bảng. Với mỗi disk, diskwatch cho biết process nào và file nào đang đọc/ghi, và file nào dùng băng thông nhiều nhất.

## Cài đặt
Tải `diskwatch-<phiên bản>-x86_64-windows.zip` ở trang Releases, giải nén, kiểm tra SHA-256 với file `.sha256`. Hoặc tự build: `cargo build --release -p diskwatch`.

## Dùng
Số liệu tổng theo disk (không cần quyền admin):

```
diskwatch disks
```

Theo dõi process và file cần **terminal chạy bằng quyền Administrator** (ETW của kernel):

```
diskwatch tui                                   # giao diện, mỗi disk một tab
diskwatch top --by file --interval 1s           # mỗi disk một khối
diskwatch top --disk 1 --by process --sort iops
diskwatch export --format csv --seconds 30      # in ra màn hình
diskwatch export --format json --seconds 30 --output out.json
diskwatch export --disk 1 --seconds 30          # chỉ một disk (mặc định: mọi disk)
diskwatch watch --warn-mib-s 5 --crit-mib-s 50 --repeat-read-mib 512   # tự chọn ngưỡng cảnh báo (mặc định 2 / 20 MB/s, 256 MB)
```

Giao diện đồ họa kiểu Resource Monitor, mỗi ổ một panel. Bố cục hoàn toàn do bạn quyết: kéo tab để chia đôi, di chuyển, gộp nhóm hoặc thả ra thành cửa sổ nổi; nút `+` thêm panel (bảng Storage, cả ổ, chỉ đồ thị, chỉ process, chỉ file) cho bất kỳ ổ nào; ba nút "Layout" áp dụng bố cục mẫu; mỗi ổ còn mở được ở cửa sổ hệ điều hành riêng. Bố cục chỉ nằm trong bộ nhớ, không lưu ra đĩa:

```
diskwatch-gui                    # ngôn ngữ mặc định: English
diskwatch-gui --lang vi          # en, vi, zh, ja (cũng đổi được trong cửa sổ)
diskwatch-gui --tabs             # bố cục mẫu ban đầu: các ổ là tab (mặc định: mỗi ổ một cột)
diskwatch-gui --monitor          # bố cục mẫu kiểu Resource Monitor: bảng bên trái, đồ thị các ổ bên phải
diskwatch-gui --open-window 1    # mở ổ 1 ở cửa sổ riêng
diskwatch-gui --demo             # dữ liệu giả, không cần Administrator
```

Trong cửa sổ đồ họa:
- Nút **Freeze display / Unfreeze display** (trước đây Pause / Resume): chỉ đóng băng những gì đang hiển thị (bảng, đồ thị và danh sách cảnh báo); mặc định tắt. Việc giám sát, danh sách cảnh báo đã kết thúc, log cảnh báo và nháy thanh tác vụ vẫn chạy ngầm. Khi đang đóng băng, thanh công cụ ghi giờ đóng băng và số cảnh báo mới xuất hiện từ đó (D51).
- **Bảng Cài đặt (D59)**: bấm nút bánh răng ở cuối thanh công cụ (có chấm vàng khi đang ẩn cảnh báo) để mở bảng trượt vào từ bên phải; đóng bằng **Xong**, phím Esc hoặc bấm ra ngoài; dùng được bằng bàn phím (Tab, Space/Enter). Thanh công cụ chỉ còn: bố cục mẫu, Restore layout, Freeze display, cửa sổ trung bình (5/10/30/60 giây), AI analysis, AI bridge và nút bánh răng. Trong bảng, theo nhóm: **Hiển thị** (ngôn ngữ, giao diện Hệ thống/Sáng/Tối, cùng thang đo cho mọi ổ, hiện gợi ý), **Cảnh báo** (hiện cảnh báo, nháy thanh tác vụ, ghi cảnh báo ra tệp, ngưỡng cảnh báo), **Riêng tư và lưu trữ** (Ghi nhớ cài đặt, mở thư mục) và **Giới thiệu** (phiên bản, commit, giờ biên dịch, chạy từ lúc nào, nút Sao chép). Chế độ Sáng đã được kiểm tra cho mọi màu (đọc/ghi, mức độ cảnh báo, đồ thị, dải thông báo).
- **Ghi nhớ cài đặt (D59)**: CÔNG TẮC MẶC ĐỊNH TẮT và khi tắt thì không ghi gì cả. Đây là chỗ đầu tiên diskwatch ghi một tệp cài đặt, và chỉ khi bạn bật: tệp `%LOCALAPPDATA%\diskwatch\settings.json` (cùng thư mục với `alerts.jsonl`) chứa số phiên bản và các lựa chọn giao diện của bạn (ngôn ngữ, giao diện sáng/tối, ngưỡng cảnh báo, cửa sổ trung bình, các công tắc, chiều cao các phần, bố cục mẫu), TUYỆT ĐỐI không có tên process, đường dẫn, cảnh báo hay bộ lọc. Chỉ ghi khi có thay đổi (gộp trong khoảng nửa giây), ghi qua tệp tạm rồi đổi tên. Tắt công tắc là xóa tệp ngay. Khi khởi động, nếu tệp có thì đọc nó (giới hạn 64 KiB, trường lạ bị bỏ qua, giá trị sai quay về mặc định từng trường, không bao giờ làm ứng dụng lỗi); tùy chọn dòng lệnh (`--lang`, `--profile`, `--tabs`, `--monitor`) luôn thắng tệp trong lần chạy đó và không ghi đè giá trị trong tệp cho tới khi bạn tự đổi. Tệp tồn tại chính là trạng thái bật của công tắc. "Chỉ lưu lựa chọn giao diện" chỉ nói về tệp này: log cảnh báo (`alerts.jsonl`, có tên process nhưng không có tên tệp, có công tắc riêng "Ghi cảnh báo ra tệp") và log lỗi (`errors.jsonl`, tắt bằng `--no-error-log`) là các tệp riêng, quản lý riêng, không phụ thuộc công tắc Ghi nhớ cài đặt.
- **Chọn dòng, tô sáng liên kết, menu chuột phải (D60)**: bấm một dòng của bảng tiến trình hoặc bảng tệp để chọn (bấm lần nữa hoặc Esc để bỏ chọn). Dòng được chọn nhớ theo tiến trình (PID và tên) hoặc theo tệp (đường dẫn và PID), nên vẫn sáng khi bạn đổi cách sắp xếp hay khi bảng cập nhật mỗi giây; nếu dòng tạm không có trong bảng (bị lọc, bị ẩn) thì vẫn giữ lựa chọn và hiện dòng nhắc nhỏ. Chọn một tiến trình thì các tệp của nó được tô nhạt, chọn một tệp thì dòng tiến trình của nó được tô nhạt. Bàn phím: Up/Down chuyển dòng, Ctrl+C sao chép dòng đã chọn, Ctrl+G (từ dòng tệp) đến tiến trình của tệp, Esc bỏ chọn; Ctrl+F và Esc trong ô lọc hoạt động như cũ. Chuột phải vào một dòng: **Filter by this process / file**, **Hide this process from the table** (ẩn khỏi bảng của ổ đó, hiện thành nhãn "Đã ẩn: x ×" bấm để hiện lại; chỉ ẩn khỏi bảng, cảnh báo không bị ảnh hưởng), **Copy name / PID / path / row / table** (TSV vào clipboard, bảng tối đa 500 dòng), **Ignore alerts for this process** (như nút Ignore ở cảnh báo, có Undo), **Open containing folder** (chỉ cho tệp trên ổ đĩa cục bộ dạng C:...; mở Explorer với tệp được chọn) và **Go to process** (chọn và cuộn tới tiến trình của tệp; nếu tiến trình không còn trong khoảng thời gian này, hoặc bị bộ lọc hay nhãn "Đã ẩn" che, sẽ có thông báo ngắn kèm nút để bỏ lọc hoặc hiện lại). Không ghi gì ra đĩa.
- `Ctrl+F` đưa con trỏ vào ô lọc của panel dùng gần nhất, `Esc` xoá nội dung ô lọc.
- Trong `diskwatch tui`: phím `Space` tạm dừng/tiếp tục (hiện `[PAUSED]`).

Không có quyền Administrator thì cửa sổ vẫn hiện số liệu theo ổ (đồ thị, hàng đợi, phản hồi) và có nút "Restart as Administrator" để thu thêm process/file.

Lọc: `--process <chữ>` và `--path <chữ>` (không phân biệt hoa thường).

Tuỳ chọn của `diskwatch top`: `--disk <số>` (chỉ một ổ), `--by file|process`, `--sort bytes|iops`, `--interval <thời gian>` (ví dụ `500ms`, `1s`, `2m`; mặc định `1s`), `--window <giây>` (cửa sổ lấy trung bình, mặc định 5), `--count <số>` (số dòng mỗi ổ, mặc định 10), `--iterations <N>` (dừng sau N lần làm mới, 0 = chạy đến khi Ctrl+C).

Tuỳ chọn của `diskwatch watch`: `--duration <giây>` (0 = chạy đến khi Ctrl+C), `--min-severity info|warning|critical`, `--log <file>` (ghi thêm mỗi cảnh báo mới vào file JSON Lines; mặc định `%LOCALAPPDATA%\diskwatch\alerts.jsonl`), `--no-log` (không ghi log cảnh báo), `--log-paths` (ghi cả đường dẫn file vào log; mặc định không ghi tên file). `--profile auto|standard|nvme` (mặc định `auto`, xem bên dưới); `--warn-mib-s`, `--crit-mib-s`, `--repeat-read-mib` vẫn ghi đè giá trị của profile (và vẫn được kiểm tra với mức còn lại của profile, ví dụ `--warn-mib-s` không được cao hơn mức critical của profile).

**Profile ngưỡng (`--profile`, có ở `diskwatch watch` và `diskwatch mcp`).** Ngưỡng mặc định hợp với ổ quay và SSD SATA; trên ổ NVMe chúng báo nhầm các việc bình thường (build, cài đặt). Profile được chọn **một lần lúc khởi động**, không nhớ lại giữa các lần chạy và không ghi gì ra đĩa; `diskwatch watch` in một dòng `profile: nvme (auto)` ra stderr để bạn thấy đã chọn gì.
- `auto` (mặc định): dùng `nvme` chỉ khi **mọi** ổ đang theo dõi đều được nhận diện là NVMe (không cần quyền Administrator); ổ nào không rõ thì dùng `standard`.
- `standard`: đúng như trước đây (hàng đợi 4/16, độ trễ 50/200 ms, ghi liên tục 2/20 MB/s, đột biến tối thiểu 10 MB/s).
- `nvme`: hàng đợi 8/32, độ trễ 30/100 ms, ghi liên tục 20/100 MB/s, đột biến tối thiểu 50 MB/s.
Profile áp cho các phát hiện (Findings) và cho watchdog. Với `diskwatch mcp`, `get_status` và `find_anomalies` trả thêm trường `profile`; khi nối vào app đang chạy bằng quyền Administrator qua cầu nối, watchdog vẫn là của app.

**Biết đang chạy bản nào.** `diskwatch --version` (hoặc `diskwatch version`) in một dòng: phiên bản, mã commit git (thêm `-dirty` nếu lúc build cây thư mục có thay đổi chưa commit, `unknown` nếu build không có git) và giờ build, ví dụ `diskwatch 0.2.0 (7f63581, built 2026-12-01 07:49)`. Giờ build là giờ sửa file của chính file `.exe` đang chạy (giờ máy bạn), nên đổi một crate phụ thuộc cũng cập nhật đúng. Cửa sổ GUI hiện cùng thông tin ở dòng trạng thái dưới cùng (`v0.2.0 · 7f63581 · built 2026-12-01 07:49 · running since 00:31`; rê chuột để xem đầy đủ, bấm để sao chép; nếu cửa sổ chạy từ hôm trước thì giờ chạy có kèm ngày) và trên tiêu đề cửa sổ. `get_status` của MCP trả thêm `build` (`version`, `git`, `built_ms`). Không có đường dẫn hay tên người dùng trong thông tin này.

Log lỗi của ứng dụng (panic, collector lỗi) mặc định ghi vào `%LOCALAPPDATA%\diskwatch\errors.jsonl`; `--no-error-log` (có ở `top`, `watch`, `mcp`) tắt việc này.

Đơn vị dung lượng và tốc độ (KB, MB, GB, TB, KB/s, MB/s...) tính theo 1024, giống Windows Explorer và Task Manager (không dùng 1000 như một số công cụ khác).

## Cảnh báo khi có chuyện bất thường kéo dài

Có những chuyện chỉ thấy khi nhìn theo phút: một dịch vụ cứ đọc đi đọc lại một file, một process ghi liên tục. diskwatch theo dõi 5 phút gần nhất và cảnh báo:

- **Dùng ổ đĩa liên tục** (`sustained_io`): trung bình từ 2 MB/s (Warning) hoặc 20 MB/s (Critical), hoạt động ít nhất 80% thời gian.
- **Đọc lặp lại một file** (`repeated_read`): từ 256 MB, và khi biết kích thước file thì từ 10 lần kích thước đó; khi chưa biết kích thước (sau 3 giây chờ) thì phải đọc từ 1 GB (4 lần ngưỡng).
- `svchost.exe` được gắn tên dịch vụ nó đang chạy, ví dụ `svchost.exe (camsvc)`, nên biết ngay thủ phạm.
- Không báo trong 1 phút đầu; tự hết khi tình trạng chấm dứt; không báo lặp từng giây; nút ẩn ghi đúng việc nó làm, **Hide for 1 h** (con số lấy từ cấu hình thật), tooltip nói rõ phạm vi là riêng cảnh báo đó (thẻ gộp ghi số cảnh báo bị ảnh hưởng); **Ignore <process>** bỏ qua mọi process cùng tên trên mọi ổ đĩa (chỉ trong phiên chạy, hoàn tác ở mục Ignored processes). Sau mỗi lần bấm có dải **Hidden ... · Undo** trong vài giây (D51). Thẻ cảnh báo có nút **Show on disk**: mở bảng của ổ đĩa đó và lọc theo tên process.
- Giao diện co giãn theo bề rộng (D50): tên tiến trình/tệp luôn hiện, đường dẫn bị cắt Ở GIỮA để thấy tên tệp và đuôi (đủ đường dẫn trong tooltip); bảng hẹp giữ Tên + Đọc + Ghi, PID và các số bị ẩn nằm trong tooltip của dòng, có dòng nhắc cột bị ẩn; thanh công cụ chia nhóm không bị tách (nhãn + ô chọn luôn đi cùng nhau); dòng tóm tắt từng ổ là một lưới ổn định có tooltip giải thích Hàng đợi / Độ trễ / Mức hoạt động (%); mỗi đồ thị ghi rõ thang đo (`Thang đo tự động · tối đa X`), ô **Cùng thang đo cho mọi ổ** (mặc định tắt) dùng một thang cho mọi đồ thị.
- Tab **Cảnh báo & phân tích** (tiếng Anh: Alerts & findings; trước đây là Findings, tiêu đề có số cảnh báo đang hoạt động khi > 0): mỗi cảnh báo là một thẻ gập/mở được (tiến trình, PID, ổ đĩa, chi tiết, gợi ý); nút **Expand** cho panel chiếm 75% chiều cao, **Copy all** chép mọi cảnh báo và phát hiện dưới dạng văn bản để dán vào tin nhắn.
- **Hồ sơ ngưỡng (Profile)**: ngưỡng mặc định dành cho ổ cứng cơ và SSD SATA, hợp với NVMe thì không (hàng đợi, độ trễ, tốc độ liên tục đều cao hơn nhiều). Mục **Ngưỡng cảnh báo (Alert thresholds)** trong bảng Cài đặt (nút bánh răng) là danh sách chọn một `Auto` / `Standard` / `NVMe`; `Auto` chỉ chọn NVMe khi mọi ổ vật lý đều là NVMe (nhận diện không cần quyền Administrator), máy lẫn lộn hoặc không rõ thì giữ ngưỡng chuẩn. NVMe: hàng đợi 8/32, độ trễ 30/100 ms, tốc độ liên tục của watchdog 20/100 MB/s, đột biến tối thiểu 50 MB/s. Đổi lúc đang chạy, áp dụng cho tab Cảnh báo & phân tích, phân tích AI và watchdog (giữ nguyên lịch sử đã thu). Cờ khởi động `diskwatch-gui --profile auto|standard|nvme` (giá trị sai thoát với mã 2). Chỉ có hiệu lực trong phiên chạy, không ghi gì ra đĩa. Chế độ `--demo` không nhận diện ổ (Auto = Standard) và giữ ngưỡng nhạy riêng của demo.
- Cảnh báo Warning/Critical đã hết, đã ẩn hoặc đã Ignore vẫn nằm trong mục **Ended alerts · this session** kèm giờ bắt đầu, giờ kết thúc và LÝ DO kết thúc (tự hết / đã ẩn / đã bỏ qua process) (tối đa 200, chỉ trong bộ nhớ nên mất khi đóng ứng dụng; bản lưu trên đĩa là `alerts.jsonl`, đường dẫn hiện ngay trong mục này khi đang ghi log; nút **Clear list in memory** chỉ xóa danh sách trong bộ nhớ). Ô **Show alerts** (trước đây Alerts) chỉ điều khiển phần HIỂN THỊ (dải cảnh báo, danh sách, nháy taskbar); khi tắt, việc giám sát, log và danh sách đã kết thúc vẫn ghi tiếp. Process đã "Ignore" nằm trong mục **Ignored processes**, bấm **Watch again** để theo dõi lại.
- **Cờ "phục vụ từ bộ nhớ đệm"** (chỉ là thông tin thêm, không lọc, không ẩn, không hạ mức của cảnh báo nào): ETW Kernel-File đếm cả những lần đọc được hệ điều hành trả lời từ cache mà không chạm tới đĩa, nên "X keeps re-reading F" có thể không tốn gì của đĩa thật. Khi PDH cho biết ổ đĩa vật lý đọc ít hơn 50% số byte mà process đã đọc ở mức file trong cùng khoảng thời gian, thẻ cảnh báo thêm dòng nhỏ "Mostly served from the OS cache: the disk itself read only X of Y in that time"; từ 50% trở lên (50% khi chưa có cờ, 70% nếu đang là cờ cache, để không nhấp nháy) thì ghi "May have been read from the disk" (ổ đĩa đếm cả các process khác nên đây chỉ là "có thể", không khẳng định); không có dữ liệu PDH, hoặc cảnh báo `sustained_io` chủ yếu là ghi, thì không có dòng nào. Dòng này (và một nhãn ngắn ở dải cảnh báo trên cùng và tiêu đề thẻ) nằm cả trong Copy / Copy all / Ended alerts, trường `cache` (chỉ có số) trong MCP `get_alerts` và cầu nối, và trường `cache` + hai số byte trong `alerts.jsonl` khi biết. `diskwatch watch` in dòng `Cache:` khi biết; lệnh này không tự lấy mẫu PDH nên hiện không có cờ (app GUI và `diskwatch mcp` có).
- Trạng thái dữ liệu (D52): bảng process/tệp rỗng nói rõ lý do thay vì chỉ "Waiting": đang khởi động, chưa có quyền Administrator (hướng dẫn và nút UAC nằm ngay trong vùng bảng), ETW không khởi động được (hiện lỗi và bước tiếp theo), dữ liệu cũ do đang đóng băng, đã kết nối nhưng ổ không có hoạt động trong cửa sổ trung bình. Nếu bấm UAC rồi hủy hoặc Windows không mở được bản Administrator thì có dòng thông báo, cửa sổ vẫn chạy. Dòng "No anomalies detected" ghi rõ căn cứ (`dựa trên N giây gần nhất của M ổ đĩa`), và không bao giờ ghi như kết quả sạch khi chưa có số liệu hoặc khi sự kiện bị mất/chưa có tên. Nút **?** cạnh ô Ngưỡng cảnh báo giải thích vì sao Auto chọn Standard hay NVMe (liệt kê từng ổ đã nhận diện, ổ không nhận diện được ghi là chưa rõ) và đổi thì thay đổi gì. Thanh công cụ có nút **Restore layout** (áp lại bố cục đang dùng) và gợi ý ở thanh dưới có nút **Hide tip**.
- Hoàn thiện giao diện (D54): ô lọc có dấu × nằm trong ô (chỉ hiện khi có chữ, Esc vẫn xóa) và co theo chiều rộng còn lại; dòng bản build ở thanh dưới có gạch chân, con trỏ bàn tay (bấm để sao chép), khi hẹp chỉ hiện phiên bản và commit (tooltip và bản sao vẫn đủ); bảng Storage đánh dấu ổ đang có cảnh báo bằng chấm và tên màu theo mức nặng nhất; khi đã đóng hoặc đổi panel thì nút **Restore layout** đổi màu, và đổi bố cục thay cho bố cục tự sắp xếp thì có dải **Undo** trong 8 giây.
- Đổi kích thước từng phần của panel ổ đĩa (D55): dưới đồ thị, dưới bảng tiến trình và dưới bảng tệp có thanh kéo (đường mảnh có chấm); kéo để đổi chiều cao, bấm đúp để về mặc định (chưa kéo thì giữ nguyên như cũ). Chiều cao chỉ giữ trong bộ nhớ theo từng ổ, không ghi ra đĩa; khi các phần cộng lại cao hơn cửa sổ thì panel cuộn dọc.
- Thanh kéo chia lại chiều cao (D62): kéo thanh dưới một phần là dời đường ngăn giữa phần đó và phần mở kế tiếp (đồ thị đổi với bảng tiến trình, bảng tiến trình đổi với bảng tệp), tổng chiều cao giữ nguyên nên dữ liệu không bị đẩy xuống dưới màn hình; mỗi bảng luôn giữ ít nhất hai dòng, đồ thị giữ 60 px. Vùng bấm của thanh cao 22 px (đường kẻ vẫn mảnh), có nền khi rê chuột hoặc có focus, tên riêng (Chiều cao đồ thị / bảng tiến trình / bảng tệp); khi đang có focus, phím Lên / Xuống đổi 12 px (giữ Shift: 48 px); lúc kéo có nhãn tên phần và chiều cao thay cho tooltip. Bấm đúp, Home hoặc Enter đặt lại tất cả; bấm phải ra **Vừa nội dung** (phần đó co theo số dòng) và **Đặt lại chiều cao**.
- Dễ đọc hơn (D62): chữ phụ (thông báo bảng trống, ghi chú, dòng Findings, thanh trạng thái, lý do kết thúc, nhãn Tiến trình / Ổ) đạt tương phản tối thiểu 4,5:1 ở cả hai giao diện (có test tính tỉ lệ). Cảnh báo đã kết thúc có viền trung tính và huy hiệu **Đã từng Nghiêm trọng** (không còn giống cảnh báo đang chạy), lý do kết thúc hiện thành dòng chữ rõ; bảng Lưu trữ đánh dấu ổ có cảnh báo bằng huy hiệu có chữ (`!!` Nghiêm trọng, `!` Cảnh báo, `i` Thông tin) chứ không chỉ bằng màu. Thanh công cụ tối đa hai hàng ở 760 px, dòng tóm tắt ổ luôn hiện. Khi cả hai bảng đều trống, panel chỉ nói một lần lý do. Tên tiếng Việt: **Mức hoạt động (%)**, **Độ trễ**, **Thang đo tự động**.
- **Copy all** có thêm **Copy without file paths** (cùng nội dung nhưng bỏ đường dẫn tệp, dùng cùng mô hình ẩn dữ liệu của cầu nối MCP: giữ tên process và số liệu) và chữ **Copied** xác nhận; đầu văn bản ghi phiên bản/commit, hồ sơ ngưỡng và giờ chụp dữ liệu (D51).
- **Bàn phím, phạm vi rõ và Cài đặt dễ dùng hơn (D64)**: menu chuột phải của dòng bảng ghi đúng phạm vi: `Hide all chrome.exe from both tables of this disk` (mọi PID, chỉ trên ổ này, cảnh báo và ổ khác không đổi) và `Ignore all chrome.exe (every disk)` (cùng chữ và chú thích với thẻ cảnh báo, riêng `svchost.exe` ghi rõ là bỏ qua MỌI dịch vụ trong nó, đến khi diskwatch chạy lại; vẫn có Undo). **Shift+F10** mở menu của dòng đang chọn (phím Menu của bàn phím chưa dùng được vì egui không chuyển phím này cho ứng dụng); trong menu dùng Lên/Xuống (quay vòng), Enter để chọn, Esc để đóng; menu hiện sẵn `Ctrl+C` và `Ctrl+G` ở các mục tương ứng. Dòng được chọn có một thanh đặc màu nhấn ở bên trái, các dòng liên quan chỉ tô nhạt; một dòng chú thích nhỏ dưới ô lọc (và tooltip) giải thích hai dấu hiệu và các phím. Bảng Cài đặt giờ là cửa sổ "modal": khi mở, bấm hay gõ phím không tác động lên phần phía sau (bấm vào vùng tối chỉ đóng bảng), Tab và Shift+Tab chỉ đi vòng giữa các điều khiển trong bảng và nút Xong, đóng bảng thì tiêu điểm quay lại nút bánh răng. Các dòng cao 44 điểm ảnh, vùng bấm của công tắc phân đoạn, Xong và nút phụ cũng cao 44; công tắc và nút phân đoạn có viền mảnh, chế độ Sáng đạt độ tương phản 3:1 với thẻ; **Xong** là nút đặc. Chú thích ngắn (1-2 câu); số ngưỡng của bộ ngưỡng cảnh báo và danh sách ổ phát hiện được nằm trong dòng **Chi tiết** bấm mở. Chú thích "Ghi nhớ cài đặt" nói đúng tệp chỉ chứa lựa chọn giao diện và log cảnh báo / log lỗi là tệp riêng. Bảng **Findings** (phát hiện cục bộ) và hai nút Copy giờ cũng theo ngôn ngữ giao diện với cùng các con số (tốc độ ghi rõ là MB/s, không phải tổng); bản sao không đường dẫn vẫn không có đường dẫn ở mọi ngôn ngữ. Bấm vào bất kỳ chỗ nào trên dòng tiêu đề của thẻ cảnh báo là mở hoặc gập thẻ.
- **Cảnh báo đúng ngôn ngữ, thẻ gọn, phạm vi rõ (D61)**: tiêu đề, chi tiết và gợi ý của cảnh báo giờ hiện bằng ngôn ngữ đang chọn (English, Tiếng Việt, 中文, 日本語), cùng các con số như bản tiếng Anh; tên process, tên dịch vụ, tên tệp và đơn vị (KB/MB/GB, cơ số 1024) giữ nguyên. Bản sao chép cũng theo ngôn ngữ giao diện, và "Copy without file paths" vẫn không có đường dẫn ở mọi ngôn ngữ. Mỗi thẻ cảnh báo là một dòng gọn (mức độ, process, ổ đĩa, con số chính, số tệp, thời gian) mở ra bằng cách bấm vào tên hoặc mũi tên; nút **Expand all / Compact** cạnh tiêu đề Alerts mở hoặc gập tất cả (danh sách dài mặc định gọn). Gợi ý là chữ thường, chỉ lệnh mới in chữ đơn cách. Nút **Ignore** ghi đúng phạm vi: `Ignore all backup.exe (every disk)`, riêng `svchost.exe` ghi `Ignore ALL services in svchost.exe (every disk)` vì nó bỏ qua mọi dịch vụ do svchost chạy, ở mọi ổ đĩa; vẫn có Undo và Watch again. Dải Undo nói rõ đã ẩn gì (tên process, tệp hoặc nhóm tệp), và cảnh báo đã ẩn còn trong thời gian ẩn ở mục Ended alerts có nút **Show again**. **Show this process on Disk N** nói rõ nó đặt bộ lọc; panel hiện dải "bộ lọc đặt từ cảnh báo" kèm **Clear filter**. Lỗi ETW chọn lời khuyên theo nguyên nhân (cần Administrator / phiên đã tồn tại hoặc hết giới hạn / không tìm thấy tệp hay provider / chưa rõ nguyên nhân), cho chép nguyên văn lỗi và nói rõ số liệu theo ổ vẫn chạy. Cửa sổ hẹp (dưới 800 px): nhóm đang dùng được ưu tiên phần lớn chỗ, dải cảnh báo chỉ giữ mức độ, đối tượng và Details (Hide, Ignore nằm trên thẻ), dòng tóm tắt của ổ đĩa luôn hiện khi cuộn. Chữ phụ (giờ, lý do kết thúc, ghi chú "chỉ trong bộ nhớ", "+N more") rõ hơn, và các nút hoàn tác cao tối thiểu 26 điểm ảnh.
- Mỗi cảnh báo có **gợi ý bằng chữ** (ví dụ `Restart-Service camsvc` chạy trong PowerShell Administrator) kèm nút Copy. **diskwatch không bao giờ tự chạy lệnh nào.**

Hiện ở: dải cảnh báo trong giao diện (có thể nhấp nháy thanh taskbar, tắt được), mục Alerts của tab Cảnh báo & phân tích, lệnh `diskwatch watch` (in từng cảnh báo mới ra màn hình, `--duration`, `--min-severity`), và công cụ MCP `get_alerts`. Cần quyền Administrator vì dùng dữ liệu process và file.

## Cho AI agent dùng (MCP)

`diskwatch mcp` là một MCP server chạy qua stdin/stdout (không mở cổng mạng, không gửi gì ra ngoài). Agent của bạn (Claude Code, Claude Desktop...) hỏi được ổ nào đang bận, process và file nào đang dùng ổ đó, và các bất thường. Công cụ: `get_status`, `list_disks`, `disk_history`, `top_processes`, `top_files`, `find_anomalies`, `get_alerts`.

```
claude mcp add diskwatch -- C:\đường\dẫn\diskwatch.exe mcp
```

Hoặc trong file cấu hình MCP của agent: `{"mcpServers":{"diskwatch":{"command":"C:\đường\dẫn\diskwatch.exe","args":["mcp"]}}}`.

- Muốn có process và file thì tiến trình phải chạy bằng quyền Administrator (chạy agent hoặc terminal elevated). Không có quyền thì vẫn có số liệu theo ổ và `get_status` nói rõ lý do.
- Mặc định agent chỉ thấy ổ đĩa và đuôi file (`C:\*.mkv`), không thấy tên file. `--allow-full-paths` cho phép đường dẫn đầy đủ; `--hide-process-names` đổi tên process thành `process-1`, `process-2`...
- **Dùng dữ liệu của app đang chạy bằng quyền Administrator (cầu nối).** Agent thường khởi động `diskwatch mcp` không có quyền admin nên không thấy process/file. Trong giao diện (đang elevated), mở panel **MCP bridge** (nút trên thanh trên cùng) và tick "Allow AI agents to read disk data". Khi đó `diskwatch mcp` tự nối vào app qua một named pipe cục bộ và có đủ dữ liệu. **Tắt mặc định** ở mỗi lần mở app, không nhớ lại, không ghi ra đĩa. Bạn đặt **mức tối đa** (mặc định: không có tên file; có thể chọn đuôi file hoặc đường dẫn đầy đủ; bật/tắt tên process); app áp mức đó lên mọi câu trả lời nên agent không thể vượt. Lưu ý thật: khi bật, mọi tiến trình của cùng tài khoản Windows của bạn (kể cả agent) đọc được những gì mức đó cho phép. `--no-bridge` bỏ qua cầu nối.
- `find_anomalies` trả thêm, cho mỗi phát hiện, đối tượng `params` (các con số và tên đứng sau câu chữ tiếng Anh, `kind` là mã phát hiện) để client tự diễn đạt bằng ngôn ngữ của mình; tên tiến trình bị bỏ khi dùng `--hide-process-names` (D63). Các trường cũ không đổi.
- Tuỳ chọn của `diskwatch mcp`: `--allow-full-paths`, `--hide-process-names`, `--no-bridge` (không tìm app đang chạy, chỉ thu cục bộ), `--profile auto|standard|nvme` (ngưỡng cho `find_anomalies` và watchdog cục bộ, mặc định `auto`), `--no-error-log`.
- Tên file và tên process có thể được agent gửi tiếp cho dịch vụ AI của nó: chỉ bật những tùy chọn đó khi bạn chấp nhận điều này.

## Phân tích bằng AI ngay trong ứng dụng

Giao diện có hai panel (thêm bằng nút `+`, hoặc nút "AI analysis" trên thanh trên cùng):

- **Phát hiện (Findings)**: phát hiện bất thường ngay trên máy (Active time cao, hàng đợi dài, phản hồi chậm, sắp hết dung lượng, đột biến throughput, một process chiếm gần hết lưu lượng, file phản hồi chậm, dữ liệu bị mất). Không dùng mạng.
- **AI analysis**: gửi báo cáo tóm tắt cho API của Anthropic để đánh giá toàn diện. **Tắt mặc định, chỉ chạy khi bạn tick đồng ý và bấm "Analyze now"** (hoặc bật tự động, tối thiểu 5 phút một lần). Khóa API chỉ nằm trong bộ nhớ (có nút "Use ANTHROPIC_API_KEY" và "Forget key"), không ghi ra đĩa. Mặc định không gửi tên file; nút "Preview" hiện đúng nội dung sẽ gửi. Chỉ dùng https. Bạn chịu chi phí gọi API.

Kiểm tra khóa API (không gửi dữ liệu thật nào của máy bạn, chỉ một báo cáo tự bịa):

```
$env:ANTHROPIC_API_KEY = "sk-ant-..."
cargo run -p diskwatch-ai --example check
```

## Quyền riêng tư
Tên file cho biết bạn đang làm gì, nên dữ liệu chỉ nằm trong bộ nhớ. diskwatch không ghi gì ra đĩa trừ khi bạn dùng `--output`, trừ hai log mặc định bật (log cảnh báo `alerts.jsonl`: chỉ cảnh báo mới, có tên process, không có tên tệp nếu không dùng `--log-paths`; và log lỗi `errors.jsonl`; tắt bằng `--no-log` / `--no-error-log` hoặc công tắc của GUI), và trừ khi bạn tự bật **Ghi nhớ cài đặt** trong bảng Cài đặt của GUI (`settings.json` chỉ chứa các lựa chọn giao diện, không bao giờ tên process, đường dẫn, cảnh báo hay bộ lọc; D59), không dùng mạng trừ khi bạn tự bật phân tích AI (xem trên), và luôn dừng/xóa phiên ETW (`diskwatch-kernel-file`) khi thoát; phiên cũ còn sót do sự cố sẽ được dọn ở lần chạy sau.

## Giới hạn (nói thẳng)
- I/O mức file gồm cả cache; I/O vật lý của disk thì không. Số theo file có thể lớn hơn số của disk (so với `diskwatch disks`).
- File đã mở **trước khi** diskwatch bắt đầu: diskwatch xin provider phát lại tên (rundown) nhưng chưa kiểm chứng được trên máy thật; file nào vẫn chưa có tên thì không được tính vào disk và hiện ở dòng trạng thái (`unnamed`).
- Volume trải trên nhiều disk (Storage Spaces, RAID động) được gán cho disk của extent đầu tiên. Ổ mạng không ánh xạ được (`unmapped`).
- ETW có thể mất event khi tải rất nặng; số event mất hiển thị ở dòng trạng thái.
- Tên process lấy theo PID tại lần đầu thấy; PID bị tái sử dụng có thể hiện tên cũ.

Chi tiết thiết kế: `docs/DESIGN.md`; quyết định: `docs/DECISIONS.md`.

## Giấy phép
Bản quyền thuộc về chủ sở hữu, bảo lưu mọi quyền (All Rights Reserved), xem file `LICENSE`. Không được sao chép, sửa đổi hay phân phối nếu chưa có sự cho phép bằng văn bản.
