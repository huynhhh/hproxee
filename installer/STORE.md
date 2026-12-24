# Đưa hproxee lên Microsoft Store

## Vì sao có hai bản

| | `hproxee-…-x64.msi` | `hproxee-…-store.msix` |
|---|---|---|
| Tự chuyển hướng mọi chương trình | Có (driver, cần admin) | Không |
| Proxy cục bộ 127.0.0.1 + luật + chain | Có | Có |
| Phát hành | Web của anh, GitHub | Microsoft Store |

MSIX không hỗ trợ driver và Store không nhận app cần quyền admin. Bản MSI cũng khó được duyệt: [policy 10.2.4](https://learn.microsoft.com/windows/apps/publish/store-policies) nói chung không cho phụ thuộc driver ngoài Microsoft, chỉ xét từng trường hợp với driver có chứng nhận WHCP. WinDivert không có chứng nhận này.

## Các bước nộp bản Store

1. Đăng ký tài khoản lập trình viên tại <https://partner.microsoft.com/dashboard>, tạo app MSIX mới và giữ tên.
2. Mở **Product identity**, chép ba giá trị rồi build:
   ```powershell
   .\installer\build-installers.ps1 -Identity '<Package/Identity/Name>' -Publisher '<Package/Identity/Publisher>' -PublisherName '<PublisherDisplayName>' -DisplayName '<tên đã giữ>'
   ```
3. Tải file `release\hproxee-…-store.msix` lên mục **Packages**. Không cần tự ký, Store sẽ ký.
4. Điền phần mô tả, chính sách riêng tư và ghi chú duyệt bên dưới. Logo: `assets\store-listing-300.png`. Tự chụp ít nhất một ảnh màn hình.

Mỗi lần cập nhật phải tăng `version` trong `Cargo.toml`. Số đầu tiên không được là 0.

## Nội dung gợi ý (tiếng Anh)

**Description**

> hproxee is a local proxy with rules. Point Windows or a single program at 127.0.0.1:1088, and hproxee sends each connection to the proxy you choose, connects directly, or blocks it, based on the program, the host and the port.
>
> - SOCKS4, SOCKS4A, SOCKS5, HTTPS (CONNECT) and HTTP proxies, with user name and password
> - Proxy chains, automatic failover and load balancing
> - Live list of connections with traffic counters
> - Built-in proxy test
>
> hproxee does not provide proxy servers. You need your own.

**Notes for certification** (giải thích quyền `runFullTrust`)

> hproxee is a Win32 desktop program written in Rust. It needs runFullTrust to run as a desktop program, to listen on 127.0.0.1, and to read which local program owns a connection (GetExtendedTcpTable) so that rules can match by program name. It installs no driver or service and never asks for administrator rights.
> To test: press Start, then run: curl -x http://127.0.0.1:1088 https://www.example.com

**Privacy policy** (đăng lên một trang web, rồi dán link vào Partner Center)

> hproxee does not collect, store or send personal information to its developer. It has no accounts, analytics or advertising. Your proxy settings stay on your PC, and passwords are encrypted for your Windows account. Traffic goes only to the destinations and proxy servers you configure. Those servers can see your traffic under their own policies. The optional log file lists program names and destinations; it is off by default and stays on your PC.
> Contact: <email của anh>

## Phát hành bản MSI

Nên ký bằng chứng thư code signing, nếu không Windows SmartScreen sẽ cảnh báo người tải: thêm `-CertThumbprint <thumbprint>` khi build.
