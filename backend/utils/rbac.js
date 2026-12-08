const Role = require("../models/Role");
const User = require("../models/User");

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// Permissions in `codes` that the caller does NOT have (BR-02 anti-privilege-escalation)
const missingPermissions = (codes, myPermissions) =>
  [...new Set(codes)].filter((c) => !myPermissions.has(c));

// Check if `user` is the last active user holding the `super-admin` role (BR-04)
async function isLastSuperAdmin(user) {
  const sa = await Role.findOne({ code: "super-admin" });
  if (!sa || !user.roles.some((r) => String(r._id || r) === String(sa._id))) {
    return false;
  }
  const others = await User.countDocuments({
    _id: { $ne: user._id },
    status: "active",
    roles: sa._id,
  });
  return others === 0;
}

module.exports = { PASSWORD_RE, missingPermissions, isLastSuperAdmin };
