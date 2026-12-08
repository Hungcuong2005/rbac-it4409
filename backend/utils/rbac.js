const Role = require("../models/Role");
const User = require("../models/User");
const { authenticate, requirePermission } = require("../middleware/auth");
const { fail, isObjectId } = require("./http");

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  return next();
}

const missingPermissions = (codes, ownedPermissions) =>
  [...new Set(codes)].filter((code) => !ownedPermissions.has(code));

function denyEscalation(res, codes, ownedPermissions) {
  const missing = missingPermissions(codes, ownedPermissions);
  if (!missing.length) return false;
  fail(res, 403, "PRIVILEGE_ESCALATION", "Thao tác vượt quá quyền của bạn: " + missing.join(", ") + ".");
  return true;
}

async function isLastSuperAdmin(user, roleToRemove) {
  if (user.status !== "active") return false;
  const adminRole = await Role.findOne({ code: "super-admin" }).select("_id");
  if (!adminRole || (roleToRemove && !adminRole._id.equals(roleToRemove))) return false;
  if (!user.roles.some((role) => adminRole._id.equals(role?._id ?? role))) return false;

  const other = await User.exists({
    _id: { $ne: user._id },
    status: "active",
    roles: adminRole._id,
  });
  return !other;
}

const countUsers = (roleId) =>
  User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

// Với một tiến trình backend, hai thao tác ghi được kiểm tra lần lượt.
// Khóa giữ đến khi handler hoàn tất, kể cả khi client đã ngắt kết nối.
let pendingWrite = Promise.resolve();

function authorizeWrite(code, handler) {
  const check = requirePermission(code);
  return async (req, res) => {
    const previous = pendingWrite;
    let release;
    pendingWrite = new Promise((resolve) => { release = resolve; });
    await previous;
    try {
      await authenticate(req, res, () => check(req, res, () => handler(req, res)));
    } finally {
      release();
    }
  };
}

module.exports = { authorizeWrite, countUsers, denyEscalation, isLastSuperAdmin, loadRole };
