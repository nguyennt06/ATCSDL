# ATCSDL — HR Portal Lab

HR Portal là lab Flask và PostgreSQL chứa một chuỗi lỗ hổng từ **Anonymous (chưa đăng nhập) đến RCE (thực thi mã từ xa)**. Dữ liệu trong lab là dữ liệu mẫu.

## Yêu cầu

- Git và tài khoản GitHub có quyền truy cập repository.
- Docker Desktop hoặc Docker Engine kèm Docker Compose v2. Trên Docker Desktop, sử dụng Linux containers.
- Docker đang chạy và có kết nối mạng để tải image, cài dependency lần đầu.
- Các cổng `5000` và `55432` trên máy đang trống.

## Dựng target trên local

### 1. Tải source

```bash
git clone https://github.com/nguyennt06/ATCSDL.git
cd ATCSDL
```

Nếu tải source dạng ZIP, giải nén rồi mở terminal tại thư mục chứa `compose.yaml`.

### 2. Tạo cấu hình

Tạo file tên `.env` cạnh `compose.yaml` với nội dung sau, thay mật khẩu ví dụ bằng mật khẩu riêng cho lab.

```dotenv
POSTGRES_PASSWORD=ThayBangMatKhauMoiCuaBan
```

Các cấu hình còn lại được tạo tự động khi container khởi động.

### 3. Build và khởi động

```bash
docker compose up -d --build
```

Lần chạy đầu sẽ tải image, build ứng dụng, khởi tạo PostgreSQL và tạo dữ liệu mẫu. Theo dõi trạng thái và log khởi động bằng các lệnh sau.

```bash
docker compose ps
docker compose logs -f web
```

Khi log cho thấy Gunicorn đã khởi động, nhấn `Ctrl+C` để thoát chế độ xem log. Các container tiếp tục chạy.

### 4. Truy cập target

Mở **http://127.0.0.1:5000** trên trình duyệt.

Tài khoản kiểm thử có username `test`. Xem mật khẩu được tạo tự động bằng lệnh sau.

```bash
docker compose exec web cat /app/demo_accounts.local.md
```

Kiểm tra cấu hình database của lab bằng lệnh sau.

```bash
docker compose exec web python -m labctl check
```

## Dừng và khởi động lại

Dừng target và giữ dữ liệu PostgreSQL.

```bash
docker compose down
```

Khởi động lại target.

```bash
docker compose up -d
```

## Đặt lại lab

Các lệnh sau xóa volume PostgreSQL hiện tại và dựng lại lab với dữ liệu mẫu mới.

```bash
docker compose down -v
docker compose up -d --build
```
