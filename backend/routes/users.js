const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { authenticate, requirePermission } = require("../middleware/auth");
const { PASSWORD_RE, missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  userView,
  roleSummary,
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);

// Load non-deleted target user by :userId
async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) {
    return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  }
  req.target = user;
  next();
}

// Load role by :roleId
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) {
    return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  }
  req.role = role;
  next();
}

// U1: GET /api/v1/users
router.get("/", requirePermission("users:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(
    q.sort || "-createdAt",
    ["fullName", "email", "createdAt", "lastLoginAt"],
    details
  );

  if (q.status !== undefined && q.status !== "" && !["active", "locked"].includes(q.status)) {
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if (q.roleId !== undefined && q.roleId !== "" && !isObjectId(q.roleId)) {
    details.push(detail("roleId", "INVALID_VALUE", "roleId không phải ObjectId hợp lệ."));
  }
  if (q.q !== undefined && q.q !== "" && String(q.q).trim().length < 2) {
    details.push(detail("q", "MIN_LENGTH", "Từ khóa tìm kiếm q phải có ít nhất 2 ký tự."));
  }

  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId;
  if (q.q) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter)
      .sort({ ...sort, _id: 1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("roles"),
    User.countDocuments(filter),
  ]);

  res.json({
    data: items.map(userView),
    meta: pageMeta(page, limit, totalItems),
  });
});

// U2: POST /api/v1/users
router.post("/", requirePermission("users:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, [
    "email",
    "fullName",
    "phone",
    "password",
    "roleIds",
  ]);

  if (!body.password) {
    details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
  } else if (!PASSWORD_RE.test(body.password)) {
    details.push(
      detail(
        "password",
        "WEAK_PASSWORD",
        "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
      )
    );
  }

  if (body.roleIds !== undefined) {
    if (!Array.isArray(body.roleIds) || !body.roleIds.every((id) => isObjectId(id))) {
      details.push(
        detail("roleIds", "INVALID_VALUE", "roleIds phải là mảng các ObjectId hợp lệ.")
      );
    }
  }

  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  let roles = [];
  const roleIds = [...new Set((body.roleIds || []).map(String))];
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign")) {
      return fail(
        res,
        403,
        "FORBIDDEN",
        "Gán role khi tạo người dùng cần quyền roles:assign."
      );
    }
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) {
      return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");
    }
    const missing = missingPermissions(
      roles.flatMap((r) => r.permissions),
      req.permissions
    );
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán vai trò có quyền vượt quá quyền của bạn: ${missing.join(", ")}.`
      );
    }
  } else {
    roles = await Role.find({ code: "member" });
  }

  if (
    body.email &&
    (await User.exists({ email: String(body.email).trim().toLowerCase() }))
  ) {
    return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  }

  const user = await User.create({
    email: body.email,
    fullName: body.fullName,
    phone: body.phone === "" ? null : body.phone ?? null,
    passwordHash: await bcrypt.hash(String(body.password), 10),
    roles: roles.map((r) => r._id),
  });
  await user.populate("roles");

  res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});

// U3: GET /api/v1/users/:userId
router.get("/:userId", requirePermission("users:read"), loadUser, (req, res) => {
  res.json(userView(req.target));
});

// U4: PATCH /api/v1/users/:userId
router.patch("/:userId", requirePermission("users:update"), loadUser, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["fullName", "phone", "email", "status"]);

  if ("status" in body && !["active", "locked"].includes(body.status)) {
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const user = req.target;

  if (body.status === "locked") {
    if (String(user._id) === String(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự khóa tài khoản của chính mình.");
    }
    if (await isLastSuperAdmin(user)) {
      return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể khóa super-admin hoạt động cuối cùng.");
    }
  }

  if ("email" in body && body.email !== undefined) {
    const normalizedEmail = String(body.email).trim().toLowerCase();
    if (
      normalizedEmail !== user.email &&
      (await User.exists({ email: normalizedEmail, _id: { $ne: user._id } }))
    ) {
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    }
  }

  for (const k of ["fullName", "phone", "email", "status"]) {
    if (k in body) {
      user[k] = k === "phone" && body[k] === "" ? null : body[k];
    }
  }

  await user.save();
  res.json(userView(user));
});

// U5: DELETE /api/v1/users/:userId (soft delete)
router.delete("/:userId", requirePermission("users:delete"), loadUser, async (req, res) => {
  const user = req.target;
  if (String(user._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự xóa tài khoản của chính mình.");
  }
  if (await isLastSuperAdmin(user)) {
    return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể xóa super-admin hoạt động cuối cùng.");
  }

  user.status = "deleted";
  await user.save();
  res.status(204).end();
});

// UR1: GET /api/v1/users/:userId/roles
router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => {
  const data = (req.target.roles || []).filter((r) => r && r.code).map(roleSummary);
  res.json({ data, meta: { totalItems: data.length } });
});

// UR2: PUT /api/v1/users/:userId/roles/:roleId (idempotent)
router.put(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }

    await User.updateOne(
      { _id: req.target._id },
      { $addToSet: { roles: req.role._id } }
    );
    res.status(204).end();
  }
);

// UR3: DELETE /api/v1/users/:userId/roles/:roleId (idempotent)
router.delete(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    if (String(req.target._id) === String(req.user._id)) {
      return fail(
        res,
        403,
        "SELF_ACTION_FORBIDDEN",
        "Không thể tự gỡ vai trò của chính mình."
      );
    }

    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gỡ role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }

    if (req.role.code === "super-admin" && (await isLastSuperAdmin(req.target))) {
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể gỡ vai trò super-admin khỏi quản trị viên tối cao cuối cùng."
      );
    }

    await User.updateOne(
      { _id: req.target._id },
      { $pull: { roles: req.role._id } }
    );
    res.status(204).end();
  }
);

// Bonus: GET /api/v1/users/:userId/permissions — effective permissions & sources
router.get(
  "/:userId/permissions",
  requirePermission("users:read"),
  loadUser,
  (req, res) => {
    const sources = new Map();
    for (const role of req.target.roles || []) {
      if (!role || !role.code) continue;
      for (const perm of role.permissions || []) {
        if (!sources.has(perm)) sources.set(perm, []);
        sources.get(perm).push(roleSummary(role));
      }
    }
    const data = [...sources.keys()]
      .sort()
      .map((code) => ({ code, grantedBy: sources.get(code) }));
    res.json({ data, meta: { totalItems: data.length } });
  }
);

module.exports = router;
