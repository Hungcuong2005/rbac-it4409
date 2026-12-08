const express = require("express");
const Role = require("../models/Role");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { authorizeWrite, countUsers, denyEscalation, loadRole } = require("../utils/rbac");
const {
  bodyDetails, detail, escapeRegex, fail, pageMeta, parsePaging, parseSort,
  permissionView, roleView, textFieldDetails,
} = require("../utils/http");

const router = express.Router();
const ROLE_SORT_FIELDS = ["name", "code", "createdAt"];
const PATCH_FIELDS = ["name", "description"];

function roleWrite(code, handler) {
  return authorizeWrite(code, (req, res) => loadRole(req, res, () => handler(req, res)));
}

async function validatePermissions(res, value) {
  if (!Array.isArray(value) || !value.every((code) => typeof code === "string")) {
    fail(res, 400, "VALIDATION_ERROR", "Danh sách quyền không hợp lệ.", [
      detail("permissions", "INVALID_TYPE", "Quyền phải là mảng mã quyền."),
    ]);
    return null;
  }
  const codes = [...new Set(value)];
  const known = new Set(await Permission.distinct("code", { code: { $in: codes } }));
  const unknown = codes.filter((code) => !known.has(code));
  if (unknown.length) {
    fail(res, 400, "PERMISSION_NOT_FOUND", "Danh sách có quyền không tồn tại.",
      unknown.map((code) => detail("permissions", "NOT_FOUND", "Không có mã quyền '" + code + "'.")));
    return null;
  }
  return codes;
}

function protectSystemRole(req, res) {
  if (!req.role.isSystem) return false;
  fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Vai trò hệ thống được bảo vệ.");
  return true;
}

router.get("/", authenticate, requirePermission("roles:read"), async (req, res) => {
  const { q } = req.query;
  const details = [];
  const { page, limit } = parsePaging(req.query, details);
  const sort = parseSort(req.query.sort || "name", ROLE_SORT_FIELDS, details);
  if (!Number.isSafeInteger((page - 1) * limit)) {
    details.push(detail("page", "OUT_OF_RANGE", "Số trang vượt phạm vi cho phép."));
  }
  if (q !== undefined && (typeof q !== "string" || !q.trim())) {
    details.push(detail("q", "INVALID_VALUE", "Nhập từ khóa hợp lệ."));
  }
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = {};
  if (q) {
    const pattern = { $regex: escapeRegex(q.trim()), $options: "i" };
    filter.$or = [{ name: pattern }, { code: pattern }];
  }
  const [roles, total] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const data = await Promise.all(roles.map(async (role) => roleView(role, await countUsers(role._id))));
  return res.json({ data, meta: pageMeta(page, limit, total) });
});

router.post("/", authorizeWrite("roles:create", async (req, res) => {
  const body = req.body ?? {};
  const details = [
    ...bodyDetails(body, ["code", "name", "description", "permissions"]),
    ...textFieldDetails(body, ["code", "name", "description"], ["description"]),
  ];
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const codes = await validatePermissions(res, Object.hasOwn(body, "permissions") ? body.permissions : []);
  if (!codes || denyEscalation(res, codes, req.permissions)) return;

  const role = await Role.create({
    code: body.code,
    name: body.name,
    description: body.description?.trim() || null,
    permissions: codes,
  });
  return res.status(201).location(req.baseUrl + "/" + role.id).json(roleView(role, 0));
}));

router.get("/:roleId", authenticate, requirePermission("roles:read"), loadRole, async (req, res) =>
  res.json(roleView(req.role, await countUsers(req.role._id))));

router.patch("/:roleId", roleWrite("roles:update", async (req, res) => {
  const body = req.body ?? {};
  const invalid = bodyDetails(body, PATCH_FIELDS);
  if (invalid.length) {
    const code = invalid[0].issue === "FIELD_NOT_ALLOWED" ? "FIELD_NOT_ALLOWED" : "VALIDATION_ERROR";
    return fail(res, 400, code, "Dữ liệu có trường không hợp lệ.", invalid);
  }
  const details = textFieldDetails(body, PATCH_FIELDS, ["description"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  if (Object.hasOwn(body, "name")) req.role.name = body.name;
  if (Object.hasOwn(body, "description")) req.role.description = body.description?.trim() || null;
  await req.role.save();
  return res.json(roleView(req.role, await countUsers(req.role._id)));
}));

router.delete("/:roleId", roleWrite("roles:delete", async (req, res) => {
  if (protectSystemRole(req, res)) return;
  if (await countUsers(req.role._id)) {
    return fail(res, 409, "ROLE_IN_USE", "Vai trò đang được gán cho người dùng.");
  }
  await req.role.deleteOne();
  return res.status(204).end();
}));

router.get("/:roleId/permissions", authenticate, requirePermission("roles:read"), loadRole, async (req, res) => {
  const entries = await Permission.find({ code: { $in: req.role.permissions } }).sort({ resource: 1, code: 1 }).lean();
  return res.json({ data: entries.map(permissionView), meta: { totalItems: entries.length } });
});

router.put("/:roleId/permissions", roleWrite("roles:update", async (req, res) => {
  if (protectSystemRole(req, res)) return;
  const body = req.body ?? {};
  const details = bodyDetails(body, ["permissions"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const codes = await validatePermissions(res, body.permissions);
  if (!codes) return;

  const existing = new Set(req.role.permissions);
  const replacement = new Set(codes);
  const changed = [
    ...codes.filter((code) => !existing.has(code)),
    ...req.role.permissions.filter((code) => !replacement.has(code)),
  ];
  if (denyEscalation(res, changed, req.permissions)) return;
  req.role.permissions = codes;
  await req.role.save();
  return res.json(roleView(req.role, await countUsers(req.role._id)));
}));

module.exports = router;
