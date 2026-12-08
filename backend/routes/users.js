const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { authenticate, requirePermission } = require("../middleware/auth");
const { authorizeWrite, denyEscalation, isLastSuperAdmin, loadRole } = require("../utils/rbac");
const {
  bodyDetails, detail, escapeRegex, fail, isObjectId, pageMeta, parsePaging,
  parseSort, textFieldDetails, userView,
} = require("../utils/http");

const router = express.Router();
const CREATE_FIELDS = ["email", "fullName", "phone", "password", "roleIds"];
const PATCH_FIELDS = ["fullName", "phone", "email", "status"];
const USER_SORT_FIELDS = ["fullName", "email", "createdAt", "lastLoginAt"];
const PASSWORD_PATTERN = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  return next();
}

function userWrite(permission, handler) {
  return authorizeWrite(permission, (req, res) => loadUser(req, res, () => handler(req, res)));
}

function userRoleWrite(handler) {
  return userWrite("roles:assign", (req, res) => loadRole(req, res, () => handler(req, res)));
}

function lastAdminConflict(res) {
  return fail(res, 409, "LAST_SUPER_ADMIN", "Phải giữ ít nhất một quản trị viên tối cao đang hoạt động.");
}

router.get("/", authenticate, requirePermission("users:read"), async (req, res) => {
  const { q, status, roleId } = req.query;
  const details = [];
  const { page, limit } = parsePaging(req.query, details);
  const sort = parseSort(req.query.sort || "-createdAt", USER_SORT_FIELDS, details);
  if (!Number.isSafeInteger((page - 1) * limit)) {
    details.push(detail("page", "OUT_OF_RANGE", "Số trang vượt phạm vi cho phép."));
  }
  if (q !== undefined && (typeof q !== "string" || q.trim().length < 2)) {
    details.push(detail("q", "INVALID_VALUE", "Từ khóa phải có ít nhất 2 ký tự."));
  }
  if (status !== undefined && !["active", "locked"].includes(status)) {
    details.push(detail("status", "INVALID_VALUE", "Trạng thái phải là active hoặc locked."));
  }
  if (roleId !== undefined && !isObjectId(roleId)) {
    details.push(detail("roleId", "INVALID_VALUE", "Mã vai trò không hợp lệ."));
  }
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = { status: status ?? { $ne: "deleted" } };
  if (roleId) filter.roles = roleId;
  if (q) {
    const pattern = { $regex: escapeRegex(q.trim()), $options: "i" };
    filter.$or = [{ fullName: pattern }, { email: pattern }];
  }
  const [users, total] = await Promise.all([
    User.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit).populate("roles"),
    User.countDocuments(filter),
  ]);
  return res.json({ data: users.map(userView), meta: pageMeta(page, limit, total) });
});

router.post("/", authorizeWrite("users:create", async (req, res) => {
  const body = req.body ?? {};
  const details = [
    ...bodyDetails(body, CREATE_FIELDS),
    ...textFieldDetails(body, ["email", "fullName", "phone"], ["phone"]),
  ];
  if (!body.password) {
    details.push(detail("password", "REQUIRED", "Nhập mật khẩu."));
  } else if (typeof body.password !== "string" || !PASSWORD_PATTERN.test(body.password)
    || Buffer.byteLength(body.password) > 72) {
    details.push(detail("password", "WEAK_PASSWORD",
      "Mật khẩu cần ít nhất 8 ký tự, tối đa 72 byte, có chữ hoa, chữ số và ký tự đặc biệt."));
  }
  if (body.roleIds !== undefined && (!Array.isArray(body.roleIds) || !body.roleIds.every(isObjectId))) {
    details.push(detail("roleIds", "INVALID_VALUE", "Danh sách vai trò phải gồm các ObjectId hợp lệ."));
  }
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const roleIds = [...new Set((body.roleIds ?? []).map((id) => id.toLowerCase()))];
  let roles;
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign")) {
      return fail(res, 403, "FORBIDDEN", "Bạn thiếu quyền gán vai trò.");
    }
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) {
      return fail(res, 400, "ROLE_NOT_FOUND", "Danh sách có vai trò không tồn tại.");
    }
    if (denyEscalation(res, roles.flatMap((role) => role.permissions), req.permissions)) return;
  } else {
    const member = await Role.findOne({ code: "member", isSystem: true });
    if (!member) throw new Error("Thiếu vai trò member. Hãy chạy seed.js.");
    roles = [member];
  }

  const user = await User.create({
    email: body.email,
    fullName: body.fullName,
    phone: body.phone?.trim() || null,
    passwordHash: await bcrypt.hash(body.password, 10),
    roles: roles.map((role) => role._id),
  });
  await user.populate("roles");
  return res.status(201).location(req.baseUrl + "/" + user.id).json(userView(user));
}));

router.get("/:userId", authenticate, requirePermission("users:read"), loadUser, (req, res) =>
  res.json(userView(req.target)));

router.patch("/:userId", userWrite("users:update", async (req, res) => {
  const body = req.body ?? {};
  const invalid = bodyDetails(body, PATCH_FIELDS);
  if (invalid.length) {
    const code = invalid[0].issue === "FIELD_NOT_ALLOWED" ? "FIELD_NOT_ALLOWED" : "VALIDATION_ERROR";
    return fail(res, 400, code, "Dữ liệu có trường không hợp lệ.", invalid);
  }
  const details = textFieldDetails(body, PATCH_FIELDS, ["phone"]);
  if (Object.hasOwn(body, "status") && !["active", "locked"].includes(body.status)) {
    details.push(detail("status", "INVALID_VALUE", "Trạng thái phải là active hoặc locked."));
  }
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  if (body.status === "locked") {
    if (req.target._id.equals(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự khóa tài khoản.");
    }
    if (await isLastSuperAdmin(req.target)) return lastAdminConflict(res);
  }

  for (const field of PATCH_FIELDS) {
    if (Object.hasOwn(body, field)) {
      req.target[field] = field === "phone" ? body.phone?.trim() || null : body[field];
    }
  }
  await req.target.save();
  return res.json(userView(req.target));
}));

router.delete("/:userId", userWrite("users:delete", async (req, res) => {
  if (req.target._id.equals(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự xóa tài khoản.");
  }
  if (await isLastSuperAdmin(req.target)) return lastAdminConflict(res);

  // Giữ email và lịch sử của tài khoản bằng cách đổi trạng thái.
  req.target.status = "deleted";
  await req.target.save();
  return res.status(204).end();
}));

router.get("/:userId/roles", authenticate, requirePermission("users:read"), loadUser, (req, res) => {
  const { roles } = userView(req.target);
  return res.json({ data: roles, meta: { totalItems: roles.length } });
});

router.put("/:userId/roles/:roleId", userRoleWrite(async (req, res) => {
  if (denyEscalation(res, req.role.permissions, req.permissions)) return;
  await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } });
  return res.status(204).end();
}));

router.delete("/:userId/roles/:roleId", userRoleWrite(async (req, res) => {
  if (req.target._id.equals(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự gỡ vai trò.");
  }
  if (denyEscalation(res, req.role.permissions, req.permissions)) return;
  if (await isLastSuperAdmin(req.target, req.role._id)) return lastAdminConflict(res);
  await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });
  return res.status(204).end();
}));

module.exports = router;
