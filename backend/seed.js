require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem vai trò và quyền của vai trò"],
  ["roles:create", "Tạo vai trò"],
  ["roles:update", "Sửa vai trò, thay bộ quyền của vai trò"],
  ["roles:delete", "Xóa vai trò"],
  ["roles:assign", "Gán / gỡ vai trò cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({
  code,
  resource: code.split(":")[0],
  action: code.split(":")[1],
  description,
}));

const ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    description: "Toàn quyền quản trị hệ thống, người dùng và phân quyền",
    isSystem: true,
    permissions: PERMISSIONS.map((p) => p.code),
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    description: "Xem, tạo, cập nhật và gán vai trò cho người dùng",
    isSystem: true,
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
    description: "Chỉ xem danh sách người dùng, vai trò và danh mục quyền",
    isSystem: true,
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    description: "Người dùng cơ bản, chỉ xem hồ sơ cá nhân",
    isSystem: true,
    permissions: [],
  },
  {
    code: "tro-giang",
    name: "Trợ giảng",
    description: "Vai trò tự tạo: hỗ trợ xem danh sách người dùng và vai trò",
    isSystem: false,
    permissions: ["users:read", "roles:read"],
  },
];

// Update personal student info, BTL teammates, and classmates before final submission
const USERS = [
  // 1. Sinh vien thuc hien (super-admin, vi tri dau tien)
  {
    email: "202416209@sis.hust.edu.vn",
    fullName: "Nguyễn Phi Hoàng",
    phone: "+84912345678",
    password: "Admin@2026",
    roles: ["super-admin"],
  },
  // 2. Thanh vien nhom BTL (user-manager, auditor, tro-giang)
  {
    email: "thanhvien1@sis.hust.edu.vn",
    fullName: "Trần Thị Minh Anh",
    phone: "+84987654321",
    password: "User@2026",
    roles: ["user-manager"],
  },
  {
    email: "thanhvien2@sis.hust.edu.vn",
    fullName: "Lê Hoàng Nam",
    phone: "+84911223344",
    password: "User@2026",
    roles: ["auditor"],
  },
  {
    email: "thanhvien3@sis.hust.edu.vn",
    fullName: "Phạm Minh Tuấn",
    phone: "+84922334455",
    password: "User@2026",
    roles: ["tro-giang"],
  },
  // 3. Cac ban ngoi xung quanh (member)
  {
    email: "an.nguyen@sis.hust.edu.vn",
    fullName: "Nguyễn Văn An",
    phone: "+84901112233",
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "binh.tran@sis.hust.edu.vn",
    fullName: "Trần Đức Bình",
    phone: "+84902223344",
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "chi.le@sis.hust.edu.vn",
    fullName: "Lê Khánh Chi",
    phone: null,
    password: "User@2026",
    roles: ["member"],
  },
  {
    email: "dung.pham@sis.hust.edu.vn",
    fullName: "Phạm Quốc Dũng",
    phone: "+84904445566",
    password: "User@2026",
    roles: ["member"],
  },
  // 4. Tai khoan danh cho giang vien kiem tra (Muc 1.2 bao cao)
  {
    email: "gv.admin@sis.hust.edu.vn",
    fullName: "Giảng viên (Super Admin)",
    phone: null,
    password: "GvAdmin@2026",
    roles: ["super-admin"],
  },
  {
    email: "gv.manager@sis.hust.edu.vn",
    fullName: "Giảng viên (User Manager)",
    phone: null,
    password: "GvManager@2026",
    roles: ["user-manager"],
  },
  {
    email: "gv.auditor@sis.hust.edu.vn",
    fullName: "Giảng viên (Auditor)",
    phone: null,
    password: "GvAuditor@2026",
    roles: ["auditor"],
  },
  {
    email: "gv.member@sis.hust.edu.vn",
    fullName: "Giảng viên (Member)",
    phone: null,
    password: "GvMember@2026",
    roles: ["member"],
  },
];

async function seedDatabase() {
  await Promise.all([
    Permission.deleteMany({}),
    Role.deleteMany({}),
    User.deleteMany({}),
  ]);
  await Promise.all([Permission.init(), Role.init(), User.init()]);

  await Permission.insertMany(PERMISSIONS);
  const roles = await Role.insertMany(ROLES);
  const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

  // Insert sequentially with slightly staggered timestamps so position #1 stays first when sorted by -createdAt
  const baseTime = Date.now() - USERS.length * 1000;
  for (let i = 0; i < USERS.length; i++) {
    const u = USERS[i];
    const ts = new Date(baseTime + (USERS.length - i) * 1000);
    await User.create({
      email: u.email,
      fullName: u.fullName,
      phone: u.phone ?? null,
      passwordHash: await bcrypt.hash(u.password, 10),
      roles: u.roles.map((code) => roleId[code]),
      createdAt: ts,
      updatedAt: ts,
    });
  }

  return {
    permissionsCount: PERMISSIONS.length,
    rolesCount: roles.length,
    usersCount: USERS.length,
  };
}

if (require.main === module) {
  (async () => {
    try {
      await mongoose.connect(process.env.MONGODB_URI);
      const stats = await seedDatabase();
      console.log(
        `Đã tạo ${stats.permissionsCount} quyền, ${stats.rolesCount} role, ${stats.usersCount} người dùng.`
      );
      await mongoose.disconnect();
    } catch (err) {
      console.error("Seed Error:", err.message);
      process.exit(1);
    }
  })();
}

module.exports = { PERMISSIONS, ROLES, USERS, seedDatabase };
