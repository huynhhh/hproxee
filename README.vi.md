<div align="center">
  <img src="assets/store-listing-300.png" width="96" alt="Logo hproxee">
  <h1>hproxee</h1>
  <p><b>Phần mềm điều hướng proxy theo luật cho Windows, viết bằng Rust.</b><br>
  Cho bất kỳ chương trình nào đi qua proxy SOCKS hoặc HTTP, kể cả khi nó không có phần cài đặt proxy.</p>
  <p><a href="README.md">English</a> | Tiếng Việt</p>
  <img src="assets/screenshot.png" width="800" alt="Tab Rules của hproxee">
</div>

## Tính năng

- **Luật theo chương trình, host và cổng.** Mỗi kết nối có thể đi thẳng, qua proxy, qua chuỗi proxy, hoặc bị chặn.
- **Loại proxy:** SOCKS4, SOCKS4A, SOCKS5, HTTPS (CONNECT) và HTTP thường, có đăng nhập bằng user/password.
- **Chuỗi proxy:** nối tiếp nhiều proxy, tự chuyển khi có proxy hỏng, hoặc cân bằng tải.
- **DNS qua proxy**, để tên miền không bị tra từ máy của bạn.
- **Xem trực tiếp** kết nối, băng thông và lỗi, kèm công cụ kiểm tra proxy từng bước.
- **Chế độ proxy cục bộ:** proxy SOCKS/HTTP ở 127.0.0.1 dùng cùng bộ luật, không cần quyền admin.
- **Chạy nền gọn gàng:** đóng cửa sổ thì app vẫn chạy, có icon cạnh đồng hồ.
- **Khởi động cùng Windows** nếu bạn bật, không hỏi quyền admin mỗi lần đăng nhập.
- **Không âm thầm rò rỉ:** proxy lỗi thì kết nối báo lỗi, không tự đi thẳng trừ khi bạn cho phép.

## Cài đặt

Tải file `.msi` ở [Releases](https://github.com/huynhhh/hproxee/releases). Chỉ cần Windows 10 hoặc 11 bản 64-bit, không phải cài thêm .NET hay Visual C++.

Bộ cài chưa được ký số nên Windows SmartScreen sẽ cảnh báo. Nếu muốn, bạn có thể [tự build](#tự-build).

## Bắt đầu nhanh

1. Tab **Proxies**: thêm proxy rồi bấm **Check**.
2. Tab **Rules**: thêm luật, ví dụ chương trình `chrome.exe` với hành động là proxy của bạn. Mặc định mọi thứ khác đi thẳng.
3. Bấm **Start as administrator**, rồi bấm **Start** ở cửa sổ mới.
4. Mở lại chương trình cần đi qua proxy. Kết nối đã mở từ trước không được chuyển.

Đóng cửa sổ thì hproxee vẫn chạy, có icon cạnh đồng hồ. Muốn tắt hẳn thì bấm chuột phải vào icon, chọn **Exit**.

Muốn hproxee chạy cùng Windows thì mở app bằng quyền admin rồi bật trong **Settings**.

Có cả bản dòng lệnh, gõ `hproxee-cli` để xem các lệnh.

## Cách hoạt động

```
chương trình ──> Windows ──> driver WinDivert ──> hproxee (luật) ──┬──> proxy hoặc chuỗi ──> internet
                                                                   ├──> đi thẳng
                                                                   └──> chặn
```

hproxee bắt từng kết nối TCP mới đi ra, tìm xem chương trình nào tạo ra nó, rồi áp dụng luật đầu tiên khớp.

Toàn bộ code của hproxee viết bằng Rust: giao diện ([egui](https://github.com/emilk/egui)), xử lý gói tin, giao thức proxy và phần mạng bất đồng bộ ([Tokio](https://tokio.rs)). Phần duy nhất không phải Rust là [WinDivert](https://github.com/basil00/WinDivert), vì Windows chỉ cho kernel driver đã ký chuyển hướng traffic của chương trình khác.

## Có an toàn không?

Một phần mềm xin quyền admin và chuyển hướng traffic thì đáng được hỏi câu này.

- **Vì sao cần admin?** Chỉ để nạp driver và thêm một luật tường lửa. Chế độ proxy cục bộ không cần.
- **Có gửi gì về không?** Không. Không tài khoản, không thống kê, không kiểm tra cập nhật.
- **Mật khẩu để ở đâu?** Trong file profile, được Windows mã hoá cho riêng tài khoản của bạn.
- **Vì sao antivirus có thể cảnh báo?** Chương trình nào cũng dùng được WinDivert, kể cả chương trình xấu, nên một số antivirus đánh dấu nó. Một số game chống gian lận cũng chặn.

Máy chủ proxy vẫn thấy bạn kết nối tới đâu. Bản thân hproxee không mã hoá traffic.

## Khi nào không nên dùng

- **Cần UDP qua proxy** (phần lớn game, gọi thoại). hproxee chỉ chuyển hướng TCP. QUIC bị chặn với chương trình đi proxy để trình duyệt chuyển sang TCP.
- **Proxy cần đăng nhập NTLM hoặc Kerberos.** Chưa hỗ trợ.
- **Cần chạy dạng Windows service**, trước khi có người đăng nhập. Chưa có.
- **Dùng Linux hoặc macOS.** Chỉ có bản Windows.

## Cần biết

- Mặc định traffic qua proxy chỉ dùng IPv4, vì nhiều proxy và SSH tunnel không tới được IPv6. Có thể đổi trong **Settings**.
- Khi bật DNS qua proxy, chương trình nhận địa chỉ tạm (`198.18.x.x`). Chương trình UDP cần tra tên miền sẽ không chạy ở chế độ này.
- Đừng chạy cùng lúc với phần mềm chuyển hướng traffic khác như Proxifier.

## Tự build

Cần có [Rust](https://rustup.rs) và Visual Studio C++ build tools kèm Windows SDK.

```powershell
git clone https://github.com/huynhhh/hproxee
cd hproxee
powershell -ExecutionPolicy Bypass -File .\build.ps1   # chương trình nằm trong .\dist
cargo test                                             # không cần quyền admin
```

`installer\build-installers.ps1` tạo file MSI và gói Microsoft Store.

## Tác giả

Huỳnh Hải Huỳnh và Claude. Gặp lỗi hoặc có ý tưởng? [Mở issue](https://github.com/huynhhh/hproxee/issues).

## Giấy phép

hproxee miễn phí và mã nguồn mở theo [giấy phép MIT](LICENSE). Bạn được dùng, sửa và chia sẻ thoải mái, kể cả cho công việc.

### Phần mềm bên thứ ba

WinDivert 2.2.2 của basil00 được đính kèm nguyên bản theo giấy phép LGPLv3 hoặc GPLv2 ([giấy phép](vendor/windivert/LICENSE), [source](https://github.com/basil00/WinDivert/tree/v2.2.2)).

Giấy phép của các thư viện Rust nằm trong `THIRD-PARTY-LICENSES.txt`, cùng thư mục với app đã cài.

hproxee không liên quan tới Proxifier hay chủ sở hữu của Proxifier.
