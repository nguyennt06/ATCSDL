# Hướng dẫn dựng HR Portal lab

## Yêu cầu

- Windows hoặc Linux có Docker Desktop/Docker Engine và Docker Compose v2.
- Docker đang chạy và máy có kết nối mạng để tải image PostgreSQL, Python và các package lúc build.
- Cổng `5000` và `55432` trên máy đang trống.

## Khởi động

1. Giải nén file ZIP vào một thư mục riêng. Mở terminal tại thư mục có `compose.yaml`.
2. Tạo file tên `.env` ở cạnh `compose.yaml` và đặt mật khẩu PostgreSQL mới vào đó:

   ```dotenv
   POSTGRES_PASSWORD=ThayBangMatKhauMoiCuaBan
   ```

   Thay giá trị ví dụ bằng mật khẩu riêng cho lab. Gói ZIP đã loại các file `.env*`; bước này tạo cấu hình mới trên máy của bạn.

3. Chạy các lệnh sau:

   ```powershell
   docker compose up -d --build
   docker compose ps
   docker compose logs -f web
   ```

   Container web tự khởi tạo schema, dữ liệu mẫu và tài khoản kiểm thử trước khi chạy ứng dụng. Khi log báo Gunicorn đã khởi động, nhấn `Ctrl+C` để thoát chế độ xem log; các container vẫn chạy.

4. Mở ứng dụng tại <http://127.0.0.1:5000>.

## Tài khoản kiểm thử

Mật khẩu của tài khoản `test` được tạo tự động. Xem thông tin đăng nhập bằng lệnh:

```powershell
docker compose exec web cat /app/demo_accounts.local.md
```

Để kiểm tra PostgreSQL và các role, chạy:

```powershell
docker compose exec web python -m labctl check
```

## Kết nối PostgreSQL từ máy host

- Host: `127.0.0.1`
- Port: `55432`
- Database: `atcsdl`
- User: `tuannguyen`
- Password: giá trị `POSTGRES_PASSWORD` trong file `.env` vừa tạo

## Dừng và dựng lại

Dừng các container nhưng giữ dữ liệu database:

```powershell
docker compose down
```

Khởi động lại target:

```powershell
docker compose up -d
```

Muốn xóa volume database và dựng dữ liệu mới, chạy `docker compose down -v` rồi `docker compose up -d --build`. Lệnh `down -v` xóa dữ liệu database hiện có.

## Lưu ý khi sử dụng

Đây là lab cố ý chứa SQL injection, mass assignment và thực thi lệnh trong container PostgreSQL. Chỉ dùng với dữ liệu mẫu trong môi trường lab. Các cổng được bind vào loopback `127.0.0.1` theo cấu hình Compose.
