const mongoose = require("mongoose");

const permissionSchema = new mongoose.Schema({
  // Mã quyền có dạng "tài nguyên:hành động", ví dụ "users:read".
  // unique yêu cầu MongoDB tạo chỉ mục duy nhất cho trường này.
  code: {
    type: String,
    required: true,
    unique: true,
  },

  // Hai trường này giúp lọc theo nhóm tài nguyên và xác định thao tác.
  resource: {
    type: String,
    required: true,
  },
  action: {
    type: String,
    required: true,
  },

  description: {
    type: String,
    default: "",
  },
});

// Xuất model để các file khác có thể nạp bằng require().
module.exports = mongoose.model("Permission", permissionSchema);