const mongoose = require("mongoose");

const userSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: [true, "Email không được để trống"],
      unique: true,
      trim: true,
      lowercase: true, // Chuẩn hóa email trước khi lưu.
      match: [/^\S+@\S+\.\S+$/, "Email không đúng định dạng"],
    },

    fullName: {
      type: String,
      required: [true, "Họ tên không được để trống"],
      trim: true,
      minlength: [2, "Họ tên phải có ít nhất 2 ký tự"],
      maxlength: [100, "Họ tên có tối đa 100 ký tự"],
    },

    phone: {
      type: String,
      default: null,
      match: [/^\+[1-9]\d{7,14}$/, "Dùng định dạng E.164, ví dụ +84912345678"],
    },

    // Truy vấn mặc định bỏ qua trường này. Luồng đăng nhập sẽ lấy hash để so sánh.
    passwordHash: { type: String, required: true, select: false },

    // Xóa mềm sẽ chuyển trạng thái sang "deleted".
    status: {
      type: String,
      enum: ["active", "locked", "deleted"],
      default: "active",
    },

    // Mỗi phần tử là _id của một Role. Dùng populate("roles") để đọc thông tin vai trò.
    roles: [{ type: mongoose.Schema.Types.ObjectId, ref: "Role" }],

    lastLoginAt: { type: Date, default: null },
  },
  { timestamps: true } // Tự quản lý createdAt và updatedAt.
);

module.exports = mongoose.model("User", userSchema);