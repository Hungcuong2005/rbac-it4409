const jwt = require("jsonwebtoken");
const User = require("../models/User");
const { fail, isObjectId } = require("../utils/http");

async function authenticate(req, res, next) {
  const token = req.get("Authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
  if (!token) {
    return fail(res, 401, "UNAUTHENTICATED", "Thiếu access token.");
  }

  let payload;
  try {
    payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
  } catch (error) {
    if (error.name === "TokenExpiredError") {
      return fail(res, 401, "TOKEN_EXPIRED", "Phiên đăng nhập đã hết hạn.");
    }
    return fail(res, 401, "INVALID_TOKEN", "Access token không hợp lệ.");
  }

  const user = isObjectId(payload?.sub)
    ? await User.findById(payload.sub).populate("roles")
    : null;
  if (!user || user.status !== "active") {
    return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
  }

  // Mỗi request đều đọc lại vai trò từ MongoDB, kể cả khi dùng token cũ.
  req.user = user;
  req.permissions = new Set(user.roles.flatMap((role) => role?.permissions ?? []));
  return next();
}

function requirePermission(...codes) {
  return (req, res, next) => {
    const missing = codes.filter((code) => !req.permissions.has(code));
    if (missing.length) {
      return fail(res, 403, "FORBIDDEN", "Bạn thiếu quyền: " + missing.join(", ") + ".");
    }
    return next();
  };
}

module.exports = { authenticate, requirePermission };
