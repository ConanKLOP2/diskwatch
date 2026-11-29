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

Không có quyền Administrator thì cửa sổ vẫn hiện số liệu theo ổ (đồ thị, hàng đợi, phản hồi) và có nút "Restart as Administrator" để thu thêm process/file.

Lọc: `--process <chữ>` và `--path <chữ>` (không phân biệt hoa thường).

## Quyền riêng tư
Tên file cho biết bạn đang làm gì, nên dữ liệu chỉ nằm trong bộ nhớ. diskwatch không ghi gì ra đĩa trừ khi bạn dùng `--output`, không dùng mạng, và luôn dừng/xóa phiên ETW (`diskwatch-kernel-file`) khi thoát; phiên cũ còn sót do sự cố sẽ được dọn ở lần chạy sau.

## Giới hạn (nói thẳng)
- I/O mức file gồm cả cache; I/O vật lý của disk thì không. Số theo file có thể lớn hơn số của disk (so với `diskwatch disks`).
- File đã mở **trước khi** diskwatch bắt đầu: diskwatch xin provider phát lại tên (rundown) nhưng chưa kiểm chứng được trên máy thật; file nào vẫn chưa có tên thì không được tính vào disk và hiện ở dòng trạng thái (`unnamed`).
- Volume trải trên nhiều disk (Storage Spaces, RAID động) được gán cho disk của extent đầu tiên. Ổ mạng không ánh xạ được (`unmapped`).
- ETW có thể mất event khi tải rất nặng; số event mất hiển thị ở dòng trạng thái.
- Tên process lấy theo PID tại lần đầu thấy; PID bị tái sử dụng có thể hiện tên cũ.

Chi tiết thiết kế: `docs/DESIGN.md`; quyết định: `docs/DECISIONS.md`.

## Giấy phép
GPL-3.0-or-later (xem file `LICENSE`). Bản sửa đổi được phân phối phải mở mã nguồn theo cùng giấy phép.
