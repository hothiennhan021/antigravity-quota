# Antigravity Gemini Quota

[![Build & Self-Test CI][ci-badge]][ci] [![Latest Release][release-badge]][releases] ![Windows 10/11][windows-badge] ![Zero External Dependencies / .NET Framework 4.8 Built-in][dependencies-badge] [![MIT License][license-badge]](LICENSE)

A Windows desktop and system tray app for tracking Gemini quotas across Google Antigravity accounts. Download the latest Windows x64 binary from [Releases][releases].

![Giao diện Antigravity Gemini Quota](assets/ui-preview.svg)

*Hình minh họa giao diện với dữ liệu mẫu.*

## Tải về & Sử dụng ngay (Quick Download)

### Cách 1 — Tải bản Portable chạy ngay (Khuyên dùng)

1. Tải `AntigravityQuota-v1.1.0-win-x64.zip` từ [Releases][releases].
2. Giải nén ZIP và chạy `AntigravityQuota.exe`. Nếu chỉ muốn tải một tệp, chọn `AntigravityQuota.exe` trực tiếp trong bản phát hành.

Bản portable hỗ trợ Windows 10/11 x64 với .NET Framework 4.8 trở lên trong dòng 4.x. Bạn có thể chạy ngay mà không cần cài .NET SDK hay Visual Studio.

Để kiểm tra tệp tải về, tải thêm `SHA256SUMS.txt` từ cùng bản phát hành và chạy lệnh tương ứng trong thư mục chứa tệp.

```powershell
Get-FileHash -Algorithm SHA256 .\AntigravityQuota.exe
Get-FileHash -Algorithm SHA256 .\AntigravityQuota-v1.1.0-win-x64.zip
```

Đối chiếu giá trị `Hash` của từng tệp với dòng có cùng tên trong `SHA256SUMS.txt`. Chữ hoa và chữ thường trong mã băm được xem là như nhau.

### Cách 2 — Tự biên dịch từ mã nguồn (1 lệnh PowerShell)

```powershell
git clone https://github.com/hothiennhan021/antigravity-quota.git
cd antigravity-quota
powershell -ExecutionPolicy Bypass -File .\show-quota.ps1
```

Lệnh PowerShell cuối tự biên dịch và mở ứng dụng. Lần biên dịch đầu thường mất khoảng một giây trên máy phổ thông, tùy cấu hình. Những lần mở sau dùng lại tệp thực thi nếu mã nguồn chưa thay đổi.

## Yêu cầu & Cấu hình đăng nhập OAuth

Ứng dụng dùng được các tài khoản đã lưu trong `%APPDATA%\antigravity-usage`. Khi cần đăng nhập hoặc làm mới phiên, ứng dụng tìm cấu hình OAuth theo thứ tự **biến môi trường → JSON trong AppData → JSON cạnh tệp thực thi → gói đã cài**. Mỗi nguồn phải cung cấp đủ cả hai giá trị. Hãy sử dụng thông tin OAuth do bạn cấu hình.

### 1. Dùng gói npm

```powershell
npm install -g antigravity-usage
```

Cách này cần Node.js và npm. Ứng dụng đọc cấu hình từ `dist\index.js` của gói nếu gói được cài theo cấu trúc thư mục được hỗ trợ.

### 2. Tạo tệp oauth-client.json

Lưu tệp UTF-8 tại `%APPDATA%\antigravity-usage\oauth-client.json` hoặc cạnh `AntigravityQuota.exe`. Cách này không cần npm. Dùng cặp khóa sau và thay các giá trị mẫu bằng thông tin OAuth của bạn.

```json
{
  "clientId": "your-oauth-client-id",
  "clientSecret": "your-oauth-client-secret"
}
```

Bạn cũng có thể dùng cặp khóa dạng gạch dưới.

```json
{
  "client_id": "your-oauth-client-id",
  "client_secret": "your-oauth-client-secret"
}
```

Giữ riêng tệp này vì nó chứa thông tin OAuth của bạn.

### 3. Đặt biến môi trường

Đặt cả `ANTIGRAVITY_OAUTH_CLIENT_ID` và `ANTIGRAVITY_OAUTH_CLIENT_SECRET` cho tiến trình chạy ứng dụng. Cách này không cần npm.

Thoát hẳn ứng dụng rồi mở lại sau khi thay đổi cấu hình OAuth đang được sử dụng.

## Tính năng

- Theo dõi hạn mức Gemini theo chu kỳ 5 giờ và 1 tuần, xem thời gian đặt lại và tự động làm mới định kỳ trong nền.
- Xếp hạng tài khoản tự động theo hạn mức khả dụng (nhãn `Ưu tiên` cho tài khoản tốt nhất) và nút `Copy` sao chép nhanh email với 1 cú nhấp.
- Quản lý danh sách tài khoản trực tiếp trên giao diện: thêm nhiều tài khoản qua trình duyệt hoặc sao chép liên kết OAuth, và nút `Xóa` (kèm hộp thoại xác nhận an toàn) để gỡ nhanh tài khoản thêm nhầm hoặc không còn sử dụng.
- Thu nhỏ xuống khay hệ thống. Khi mở ứng dụng lần nữa, giao tiếp giữa các tiến trình sẽ gọi cửa sổ đang chạy lên.
- Điều chỉnh cỡ chữ từ 85% đến 155%.
- In bảng hạn mức ra console bằng `--no-pause` và chạy bộ tự kiểm tra cô lập bằng `--self-test`.
- Giới hạn quyền truy cập dữ liệu nhạy cảm bằng ACL NTFS cho người dùng Windows hiện tại và che thông tin nhạy cảm trong chẩn đoán.

## Phím tắt

| Phím | Thao tác |
| --- | --- |
| `F5` | Làm mới hạn mức của tất cả tài khoản. |
| `Ctrl` + `+` / `-` | Tăng hoặc giảm cỡ chữ. |
| `Esc` | Hủy lượt đăng nhập đang diễn ra. Nếu không đăng nhập, ẩn cửa sổ. |

## Dòng lệnh

| Lệnh | Tác dụng |
| --- | --- |
| `.\show-quota.ps1 -NoPause` | In bảng hạn mức ra console và tự thoát. Tương đương tham số `--no-pause` của tệp thực thi. |
| `.\show-quota.ps1 -TestGuiInit` | Chạy bộ tự kiểm tra cô lập và trả mã thoát của bộ kiểm tra. |
| `.\AntigravityQuota.exe --self-test` | Chạy trực tiếp cùng bộ tự kiểm tra từ tệp thực thi. |

[ci]: https://github.com/hothiennhan021/antigravity-quota/actions/workflows/build-and-release.yml
[ci-badge]: https://github.com/hothiennhan021/antigravity-quota/actions/workflows/build-and-release.yml/badge.svg
[releases]: https://github.com/hothiennhan021/antigravity-quota/releases/latest
[release-badge]: https://img.shields.io/github/v/release/hothiennhan021/antigravity-quota
[windows-badge]: https://img.shields.io/badge/Windows-10%20%2F%2011-0078D4
[dependencies-badge]: https://img.shields.io/badge/Zero%20External%20Dependencies-.NET%20Framework%204.8%20Built--in-512BD4
[license-badge]: https://img.shields.io/badge/License-MIT-3DA639
