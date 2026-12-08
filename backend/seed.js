require("dotenv").config();

const { readFileSync } = require("node:fs");
const path = require("node:path");
const bcrypt = require("bcryptjs");
const mongoose = require("mongoose");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa hoặc mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem vai trò và quyền của vai trò"],
  ["roles:create", "Tạo vai trò"],
  ["roles:update", "Sửa vai trò và thay bộ quyền"],
  ["roles:delete", "Xóa vai trò"],
  ["roles:assign", "Gán hoặc gỡ vai trò của người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => {
  // Ví dụ, "users:read" tạo ra resource = "users" và action = "read".
  const [resource, action] = code.split(":");
  return { code, resource, action, description };
});

const SYSTEM_ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    // Quản trị viên tối cao có toàn bộ quyền trong danh mục seed.
    permissions: PERMISSIONS.map((permission) => permission.code),
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    permissions: [
      "users:read",
      "users:create",
      "users:update",
      "roles:read",
      "roles:assign",
      "permissions:read",
    ],
  },
  {
    code: "auditor",
    name: "Kiểm toán viên",
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    permissions: [],
  },
];

const CUSTOM_ROLE = {
  code: "role-viewer",
  name: "Người xem vai trò",
  permissions: ["roles:read"],
};

async function seedUsers(password, users) {
  await Role.updateOne(
    { code: CUSTOM_ROLE.code, isSystem: false },
    { $setOnInsert: { ...CUSTOM_ROLE, isSystem: false } },
    { upsert: true, runValidators: true }
  );

  const roleCodes = [...new Set(users.flatMap((user) => user.roleCodes))];
  const roles = await Role.find({ code: { $in: roleCodes } }).select("code");
  const roleIdByCode = new Map(roles.map((role) => [role.code, role._id]));
  const drafts = users.map((account) => {
    const roles = account.roleCodes.map((code) => {
      const id = roleIdByCode.get(code);
      if (!id) throw new Error("Không tìm thấy vai trò '" + code + "'.");
      return id;
    });
    return new User({ email: account.email, fullName: account.fullName, phone: account.phone, roles });
  });

  await User.init();
  let created = 0;
  for (const user of drafts) {
    // Mỗi hash có salt riêng. Mật khẩu và vai trò chỉ được đặt khi tạo tài khoản.
    user.passwordHash = await bcrypt.hash(password, 10);
    await user.validate();
    const result = await User.updateOne(
      { email: user.email },
      {
        $setOnInsert: {
          email: user.email,
          fullName: user.fullName,
          phone: user.phone,
          passwordHash: user.passwordHash,
          roles: user.roles,
        },
      },
      { upsert: true, runValidators: true }
    );
    created += result.upsertedCount;
  }
  console.log("Đã tạo " + created + " tài khoản mới.");
}

async function seed() {
  try {
    const uri = process.env.MONGODB_URI;
    if (!uri) {
      throw new Error("Thiếu MONGODB_URI trong file .env.");
    }
    const password = process.env.SEED_PASSWORD;
    if (!password || !/^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(password)
      || Buffer.byteLength(password) > 72) {
      throw new Error("SEED_PASSWORD cần ít nhất 8 ký tự, tối đa 72 byte, có chữ hoa, chữ số và ký tự đặc biệt.");
    }
    const file = process.env.SEED_USERS_FILE || path.join(__dirname, "seed-users.json");
    const users = JSON.parse(readFileSync(file, "utf8").replace(/^\uFEFF/, ""));
    if (!Array.isArray(users) || !users.length || users.some((user) =>
      !user || typeof user.email !== "string" || typeof user.fullName !== "string"
      || !Array.isArray(user.roleCodes) || !user.roleCodes.length
    )) {
      throw new Error("Danh sách seed phải gồm các tài khoản có email, fullName và roleCodes.");
    }

    await mongoose.connect(uri);
    await Permission.init(); // Chờ Mongoose khởi tạo chỉ mục unique cho code.

    await Permission.bulkWrite(
      PERMISSIONS.map((permission) => ({
        updateOne: {
          filter: { code: permission.code },
          update: { $set: permission },

          // Tìm theo code. Nếu đã có thì cập nhật, nếu chưa có thì tạo.
          upsert: true,
        },
      }))
    );

    console.log(`Đã đồng bộ ${PERMISSIONS.length} quyền.`);
    await Role.init(); // Chờ khởi tạo chỉ mục unique cho mã vai trò.

    await Role.bulkWrite(
      SYSTEM_ROLES.map(({ code, name, permissions }) => ({
        updateOne: {
          filter: { code, isSystem: true },
          update: {
            $set: { name, permissions },

            // Hai trường này được đặt lúc tạo vì schema đánh dấu chúng là immutable.
            $setOnInsert: { code, isSystem: true },
          },
          upsert: true,
        },
      }))
    );

    console.log(`Đã đồng bộ ${SYSTEM_ROLES.length} vai trò hệ thống.`);
    await seedUsers(password, users);
  } catch (error) {
    console.error("Seed thất bại:", error.message);
    process.exitCode = 1;
  } finally {
    // Đóng kết nối để tiến trình Node kết thúc sau khi seed.
    await mongoose.disconnect();
  }
}

seed();
