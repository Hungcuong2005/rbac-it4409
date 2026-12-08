require("dotenv").config(); // Nạp cấu hình từ backend/.env.

const express = require("express");
const { fail, detail } = require("./utils/http");
const cors = require("cors");
const mongoose = require("mongoose");
const path = require("node:path");

const app = express();
const port = Number(process.env.PORT || 3001);

// Đọc danh sách origin được phép từ .env.
const allowedOrigins = (process.env.CORS_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      // Chấp nhận request không có Origin, chẳng hạn khi gọi từ Postman.
      callback(null, !origin || allowedOrigins.includes(origin));
    },
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    allowedHeaders: ["Authorization", "Content-Type"],

    // Cho phép frontend đọc Location khi API trả 201 Created.
    exposedHeaders: ["Location"],
  })
);

// Đọc JSON từ request body, với giới hạn 100 KB theo đề.
app.use(express.json({ limit: "100kb" }));

app.use("/api/v1", require("./routes/auth"));
app.use("/api/v1/users", require("./routes/users"));
app.use("/api/v1/roles", require("./routes/roles"));
app.use("/api/v1/permissions", require("./routes/permissions"));
app.use(express.static(path.join(__dirname, "..", "frontend")));

// Express chỉ đến đây khi mọi route đều không khớp.
app.use((req, res) => {
  return fail(
    res,
    404,
    "ENDPOINT_NOT_FOUND",
    `Không có endpoint ${req.method} ${req.path}.`
  );
});

// Express nhận diện middleware xử lý lỗi qua đủ 4 tham số.
app.use((err, req, res, next) => {
  // Nếu phản hồi đã bắt đầu được gửi, chuyển tiếp lỗi cho Express xử lý.
  if (res.headersSent) {
    return next(err);
  }

  if (err.type === "entity.parse.failed") {
    return fail(res, 400, "MALFORMED_JSON", "Body không phải JSON hợp lệ.");
  }
  if (err.type === "entity.too.large") {
    return fail(res, 413, "PAYLOAD_TOO_LARGE", "Body vượt quá giới hạn 100 KB.");
  }
  // Mongoose trả ValidationError khi dữ liệu vi phạm quy tắc của schema.
  if (err.name === "ValidationError") {
    const details = Object.values(err.errors).map((fieldError) =>
      detail(
        fieldError.path,
        fieldError.kind === "required" ? "REQUIRED" : "INVALID_VALUE",
        fieldError.message
      )
    );

    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  // MongoDB trả mã 11000 khi một giá trị vi phạm chỉ mục unique.
  if (err.code === 11000) {
    if (err.keyPattern?.email) {
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    }

    if (err.keyPattern?.code) {
      return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");
    }

    return fail(res, 409, "CONFLICT", "Dữ liệu bị trùng.");
  }

  // Ghi chi tiết trong terminal và trả thông báo chung cho client.
  console.error(err);
  return fail(res, 500, "INTERNAL_ERROR", "Đã có lỗi phía server.");
});

async function start() {
  try {
    const uri = process.env.MONGODB_URI;

    if (!uri) {
      throw new Error("Thiếu MONGODB_URI trong file .env.");
    }
    if (!process.env.JWT_SECRET?.trim()) {
      throw new Error("Thiếu JWT_SECRET trong file .env.");
    }
    const ttl = Number(process.env.ACCESS_TOKEN_TTL || 3600);
    if (!Number.isSafeInteger(ttl) || ttl < 1) {
      throw new Error("ACCESS_TOKEN_TTL phải là số giây nguyên dương.");
    }

    // Chờ kết nối MongoDB thành công rồi mới nhận request.
    await mongoose.connect(uri);
    // Đảm bảo chỉ mục unique có sẵn trước khi bắt đầu nhận thao tác ghi.
    await Promise.all([
      mongoose.model("User").init(),
      mongoose.model("Role").init(),
      mongoose.model("Permission").init(),
    ]);
    console.log(`Đã kết nối MongoDB: ${mongoose.connection.name}`);

    app.listen(port, (error) => {
      if (error) {
        console.error("Không thể mở cổng API:", error.message);
        process.exit(1);
      }

      console.log(`API đang chạy tại http://localhost:${port}`);
    });
  } catch (error) {
    console.error("Không thể khởi động API:", error.message);
    process.exit(1);
  }
}

start();
