// Tạo một lỗi chi tiết cho một trường cụ thể, ví dụ email hoặc password.
function detail(field, issue, message) {
  return { field, issue, message };
}

// Gửi mã trạng thái HTTP và nội dung lỗi theo cùng một định dạng.
function fail(res, status, code, message, details) {
  const error = { code, message };

  // Chỉ thêm details khi có ít nhất một lỗi chi tiết.
  if (details?.length) {
    error.details = details;
  }

  return res.status(status).json({ error });
}

// Trả về lỗi chi tiết cho từng trường nằm ngoài danh sách được phép.
function notAllowedFields(body, allowed) {
  return Object.keys(body ?? {})
    .filter((field) => !allowed.includes(field))
    .map((field) =>
      detail(field, "FIELD_NOT_ALLOWED", `Trường '${field}' không được phép gửi.`)
    );
}

function bodyDetails(body, allowed) {
  if (Array.isArray(body) || typeof body !== "object" || !body) {
    return [detail("body", "INVALID_TYPE", "Body phải là một JSON object.")];
  }
  return notAllowedFields(body, allowed);
}

function textFieldDetails(body, fields, nullable = []) {
  return fields
    .filter((field) => Object.hasOwn(body, field)
      && typeof body[field] !== "string"
      && !(nullable.includes(field) && body[field] === null))
    .map((field) => detail(field, "INVALID_TYPE", "Trường này phải là chuỗi."));
}

// Kiểm tra ID lấy từ URL hoặc body trước khi truy vấn MongoDB.
function isObjectId(id) {
  return typeof id === "string" && /^[a-f0-9]{24}$/i.test(id);
}

function parsePaging(query, details) {
  // Tham số trên URL là chuỗi. Chuyển sang số và áp dụng mặc định khi bị bỏ qua.
  const page = query.page === undefined ? 1 : Number(query.page);
  const limit = query.limit === undefined ? 10 : Number(query.limit);

  if (!Number.isSafeInteger(page) || page < 1) {
    details.push(detail("page", "INVALID_VALUE", "page phải là số nguyên từ 1 trở lên."));
  }

  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    details.push(detail("limit", "OUT_OF_RANGE", "limit phải là số nguyên từ 1 đến 100."));
  }

  return { page, limit };
}

function permissionView({ code, resource, action, description }) {
  return { code, resource, action, description };
}

function parseSort(raw, allowed, details) {
  const sort = {};
  const parts = String(raw ?? "").split(",").map((part) => part.trim()).filter(Boolean);

  for (const part of parts) {
    const descending = part.startsWith("-");
    const field = descending ? part.slice(1) : part;

    // Mỗi endpoint cung cấp danh sách trường được phép dùng để sắp xếp.
    if (!allowed.includes(field)) {
      details.push(detail("sort", "FIELD_NOT_SORTABLE", `Không sắp xếp được theo '${field}'.`));
      continue;
    }

    // Mongoose dùng -1 cho giảm dần và 1 cho tăng dần.
    sort[field] = descending ? -1 : 1;
  }

  return sort;
}

function escapeRegex(value) {
  // Thêm dấu \ trước các ký tự có ý nghĩa đặc biệt trong regex.
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function pageMeta(page, limit, totalItems) {
  return {
    page,
    limit,
    totalItems,
    // Theo quy ước của đề, danh sách rỗng vẫn có totalPages là 1.
    totalPages: Math.max(1, Math.ceil(totalItems / limit)),
  };
}

// Dạng rút gọn của vai trò khi nằm trong danh sách roles của một User.
function roleSummary(role) {
  return {
    id: String(role._id),
    code: role.code,
    name: role.name,
  };
}

function userView(user) {
  return {
    id: String(user._id),
    email: user.email,
    fullName: user.fullName,
    phone: user.phone,
    status: user.status,

    // Gọi .populate("roles") ở truy vấn để lấy code và name của từng vai trò.
    roles: (user.roles ?? []).filter((role) => role?.code).map(roleSummary),

    lastLoginAt: user.lastLoginAt,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

function roleView(role, userCount) {
  return {
    ...roleSummary(role),
    description: role.description,
    isSystem: role.isSystem,
    permissions: [...role.permissions],

    // Route đếm số người dùng được gán vai trò rồi truyền kết quả vào đây.
    userCount,

    createdAt: role.createdAt,
    updatedAt: role.updatedAt,
  };
}

module.exports = {
  detail,
  fail,
  notAllowedFields,
  bodyDetails,
  textFieldDetails,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  roleSummary,
  userView,
  roleView,
  permissionView,
};
