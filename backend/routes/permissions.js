const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { detail, fail, permissionView } = require("../utils/http");

const router = express.Router();

router.get("/", authenticate, requirePermission("permissions:read"), async (req, res) => {
  const { resource } = req.query;
  if (resource !== undefined && (typeof resource !== "string" || !resource.trim())) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", [
      detail("resource", "INVALID_VALUE", "Nhập một nhóm tài nguyên hợp lệ."),
    ]);
  }
  const filter = resource ? { resource: resource.trim() } : {};
  const entries = await Permission.find(filter).sort({ resource: 1, code: 1 }).lean();
  return res.json({ data: entries.map(permissionView), meta: { totalItems: entries.length } });
});

module.exports = router;
