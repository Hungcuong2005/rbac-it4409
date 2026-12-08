# Bài tập Fullstack RBAC

Ứng dụng quản lý người dùng, vai trò và quyền. Express kiểm tra quyền ở API, MongoDB lưu dữ liệu, React render giao diện trong trình duyệt.

## Chạy ứng dụng

1. Bật MongoDB. Trong thư mục `backend`, chạy `npm ci` nếu cần cài dependencies.
2. Tạo `backend/.env` từ `backend/.env.example`. Điền `MONGODB_URI` cho database `it4409_rbac`, `JWT_SECRET` bằng chuỗi ngẫu nhiên và `SEED_PASSWORD` bằng mật khẩu thử nghiệm riêng. Giá trị `SEED_PASSWORD` dùng để đăng nhập các tài khoản khi seed lần đầu.
3. Chạy `npm run seed`, sau đó `npm start` trong thư mục `backend`. API mặc định ở `http://localhost:3001/api/v1`.
4. Mở `frontend/index.html` bằng VS Code Live Server. Hai địa chỉ mặc định được cấu hình là `http://127.0.0.1:5500` và `http://localhost:5500`. Khi dùng backend khác, sửa hằng `API_BASE` trong `frontend/index.html`.

## Tài khoản seed

`backend/seed-users.json` chứa họ tên, email và mã vai trò của bốn tài khoản. Tài khoản đầu tiên là `super-admin`. Tài khoản `auditor` mang thêm vai trò tùy chỉnh `role-viewer`.

Đăng nhập bằng email trong danh sách này và giá trị `SEED_PASSWORD` đã dùng lúc tạo tài khoản. Có thể dùng `SEED_USERS_FILE` để chọn danh sách khác khi kiểm thử.

Seed đồng bộ danh mục quyền và vai trò hệ thống theo mã. Mật khẩu và các vai trò của tài khoản được thiết lập lúc tạo mới theo email.

## Chạy bộ kiểm thử

Import `RBAC.postman_collection.json` vào Postman. Trong mục **Variables**, điền `seedPassword` và kiểm tra `baseUrl`. Collection đã có bốn email từ danh sách seed. Sau đó chạy cả collection theo thứ tự bằng **Collection Runner**, trên cơ sở dữ liệu dùng để kiểm thử.

Các ảnh trong `screenshots/` minh họa các giao diện của `super-admin`, `auditor` và `member` với dữ liệu đã seed.
