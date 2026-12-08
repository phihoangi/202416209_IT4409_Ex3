const http = require("http");
const fs = require("fs");
const path = require("path");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

process.env.JWT_SECRET = process.env.JWT_SECRET || "it4409-test-secret-key-2026-rbac";
process.env.ACCESS_TOKEN_TTL = "3600";
process.env.CORS_ORIGINS = "http://127.0.0.1:5500,http://localhost:5500";

const { app } = require("./server");
const { seedDatabase } = require("./seed");

async function apiReq(baseUrl, method, urlPath, { token, body, rawBody, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (token) reqHeaders.Authorization = `Bearer ${token}`;
  if (body !== undefined || rawBody !== undefined) {
    reqHeaders["Content-Type"] = reqHeaders["Content-Type"] || "application/json";
  }
  const start = performance.now();
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: reqHeaders,
    body: rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined,
  });
  const ms = Math.round(performance.now() - start);
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch (_) {}
  return {
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    json,
    text,
    bytes: Buffer.byteLength(text, "utf8"),
    ms,
  };
}

async function runTests() {
  const mongod = await MongoMemoryServer.create();
  const uri = mongod.getUri("it4409_rbac");
  await mongoose.connect(uri);
  await seedDatabase();

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;

  const results = [];
  const record = (id, title, pass, actual, extra = {}) => {
    results.push({ id, title, pass, actual, ...extra });
    console.log(`[${pass ? "PASS" : "FAIL"}] ${id}: ${title} -> ${actual}`);
  };

  try {
    // Login 4 roles
    const login = async (email, password) => {
      const r = await apiReq(baseUrl, "POST", "/auth/tokens", {
        body: { grantType: "password", email, password },
      });
      if (r.status !== 200) throw new Error(`Login failed for ${email}: ${r.status}`);
      return r.json.accessToken;
    };

    const tAdmin = await login("202416209@sis.hust.edu.vn", "Admin@2026");
    const tManager = await login("thanhvien1@sis.hust.edu.vn", "User@2026");
    const tAuditor = await login("thanhvien2@sis.hust.edu.vn", "User@2026");
    const tMember = await login("an.nguyen@sis.hust.edu.vn", "User@2026");

    const meManager = (await apiReq(baseUrl, "GET", "/me", { token: tManager })).json;
    const rolesRes = (await apiReq(baseUrl, "GET", "/roles?limit=100", { token: tAdmin })).json;
    const roleByCode = Object.fromEntries(rolesRes.data.map((r) => [r.code, r]));

    // T01: GET /users without token -> 401 UNAUTHENTICATED
    const t01 = await apiReq(baseUrl, "GET", "/users");
    record("T01", "GET /users không token", t01.status === 401 && t01.json?.error?.code === "UNAUTHENTICATED", `${t01.status} ${t01.json?.error?.code}`);

    // T02: GET /users with member -> 403 FORBIDDEN
    const t02 = await apiReq(baseUrl, "GET", "/users", { token: tMember });
    record("T02", "GET /users với member", t02.status === 403 && t02.json?.error?.code === "FORBIDDEN", `${t02.status} ${t02.json?.error?.code}`);

    // T03: GET /users?page=2&limit=3&sort=fullName with auditor -> 200, meta correct
    const t03 = await apiReq(baseUrl, "GET", "/users?page=2&limit=3&sort=fullName", { token: tAuditor });
    record("T03", "GET /users phân trang & sort", t03.status === 200 && t03.json?.meta?.page === 2 && t03.json?.meta?.limit === 3 && t03.json?.data?.length === 3, `${t03.status}, page=${t03.json?.meta?.page}, limit=${t03.json?.meta?.limit}, total=${t03.json?.meta?.totalItems}`);

    // T04: GET /users?q=nguyen&status=active with auditor -> 200, only matching records
    const t04 = await apiReq(baseUrl, "GET", "/users?q=nguyen&status=active", { token: tAuditor });
    const t04Match = t04.status === 200 && t04.json.data.length > 0 && t04.json.data.every((u) => u.status === "active" && (u.fullName.toLowerCase().includes("nguyen") || u.email.toLowerCase().includes("nguyen") || u.fullName.toLowerCase().includes("nguyễn")));
    record("T04", "GET /users tìm kiếm & lọc", t04Match, `${t04.status}, matched=${t04.json?.data?.length}`);

    // T05: GET /users?limit=500 -> 400 INVALID_QUERY_PARAMETER
    const t05 = await apiReq(baseUrl, "GET", "/users?limit=500", { token: tAuditor });
    record("T05", "GET /users?limit=500", t05.status === 400 && t05.json?.error?.code === "INVALID_QUERY_PARAMETER", `${t05.status} ${t05.json?.error?.code}`);

    // T06: POST /users valid -> 201, Location header, no passwordHash
    const t06 = await apiReq(baseUrl, "POST", "/users", {
      token: tManager,
      body: { email: "new.user@sis.hust.edu.vn", fullName: "Nguyễn Mới Tạo", phone: "+84909998877", password: "Init@2026" },
    });
    const createdUser = t06.json;
    record("T06", "POST /users hợp lệ", t06.status === 201 && !!t06.headers.location && !("passwordHash" in createdUser), `${t06.status}, Location=${t06.headers.location}`);

    // T07: POST /users duplicate email -> 409 EMAIL_ALREADY_EXISTS
    const t07 = await apiReq(baseUrl, "POST", "/users", {
      token: tManager,
      body: { email: "new.user@sis.hust.edu.vn", fullName: "Trùng Email", password: "Init@2026" },
    });
    record("T07", "POST /users trùng email", t07.status === 409 && t07.json?.error?.code === "EMAIL_ALREADY_EXISTS", `${t07.status} ${t07.json?.error?.code}`);

    // T08: POST /users weak password 123 -> 400 WEAK_PASSWORD
    const t08 = await apiReq(baseUrl, "POST", "/users", {
      token: tManager,
      body: { email: "weak@sis.hust.edu.vn", fullName: "Mật Khẩu Yếu", password: "123" },
    });
    const hasWeakIssue = t08.json?.error?.details?.some((d) => d.issue === "WEAK_PASSWORD");
    record("T08", "POST /users mật khẩu yếu", t08.status === 400 && hasWeakIssue, `${t08.status} ${t08.json?.error?.code} (issue=WEAK_PASSWORD)`);

    // T09: POST /users with roleIds: [super-admin] by user-manager -> 403 PRIVILEGE_ESCALATION
    const t09 = await apiReq(baseUrl, "POST", "/users", {
      token: tManager,
      body: { email: "escalate@sis.hust.edu.vn", fullName: "Leo Thang", password: "Init@2026", roleIds: [roleByCode["super-admin"].id] },
    });
    record("T09", "POST /users chống leo thang đặc quyền", t09.status === 403 && t09.json?.error?.code === "PRIVILEGE_ESCALATION", `${t09.status} ${t09.json?.error?.code}`);

    // T10: PATCH /users/:id { phone } -> 200, other fields unchanged
    const t10 = await apiReq(baseUrl, "PATCH", `/users/${createdUser.id}`, {
      token: tManager,
      body: { phone: "+84911222333" },
    });
    record("T10", "PATCH /users/:id cập nhật một phần", t10.status === 200 && t10.json?.phone === "+84911222333" && t10.json?.fullName === createdUser.fullName, `${t10.status}, phone=${t10.json?.phone}`);

    // T11: PATCH /users/:id { roles: [...] } -> 400 FIELD_NOT_ALLOWED
    const t11 = await apiReq(baseUrl, "PATCH", `/users/${createdUser.id}`, {
      token: tManager,
      body: { roles: [roleByCode["super-admin"].id] },
    });
    const hasNotAllowed = t11.json?.error?.details?.some((d) => d.issue === "FIELD_NOT_ALLOWED");
    record("T11", "PATCH /users/:id gửi trường cấm roles", t11.status === 400 && hasNotAllowed, `${t11.status} ${t11.json?.error?.code} (FIELD_NOT_ALLOWED)`);

    // T12: PATCH /users/<self> { status: "locked" } -> 403 SELF_ACTION_FORBIDDEN
    const t12 = await apiReq(baseUrl, "PATCH", `/users/${meManager.id}`, {
      token: tManager,
      body: { status: "locked" },
    });
    record("T12", "PATCH /users/<chính mình> tự khóa", t12.status === 403 && t12.json?.error?.code === "SELF_ACTION_FORBIDDEN", `${t12.status} ${t12.json?.error?.code}`);

    // T13: PUT /users/:id/roles/<auditor> twice -> 204, 204, no duplicate
    const t13a = await apiReq(baseUrl, "PUT", `/users/${createdUser.id}/roles/${roleByCode["auditor"].id}`, { token: tManager });
    const t13b = await apiReq(baseUrl, "PUT", `/users/${createdUser.id}/roles/${roleByCode["auditor"].id}`, { token: tManager });
    const t13Roles = (await apiReq(baseUrl, "GET", `/users/${createdUser.id}/roles`, { token: tManager })).json.data;
    const auditorCount = t13Roles.filter((r) => r.code === "auditor").length;
    record("T13", "PUT /users/:id/roles/:roleId idempotent", t13a.status === 204 && t13b.status === 204 && auditorCount === 1, `${t13a.status}, ${t13b.status}, count=${auditorCount}`);

    // T14: PUT /users/:id/roles/<super-admin> by user-manager -> 403 PRIVILEGE_ESCALATION
    const t14 = await apiReq(baseUrl, "PUT", `/users/${createdUser.id}/roles/${roleByCode["super-admin"].id}`, { token: tManager });
    record("T14", "PUT /users/:id/roles/<super-admin> chống leo thang", t14.status === 403 && t14.json?.error?.code === "PRIVILEGE_ESCALATION", `${t14.status} ${t14.json?.error?.code}`);

    // T15: Revoke user-manager from A (by super-admin), A calls GET /users with old token -> 403 immediately
    const tempManager = (await apiReq(baseUrl, "POST", "/users", {
      token: tAdmin,
      body: { email: "temp.mgr@sis.hust.edu.vn", fullName: "Quản Lý Tạm", password: "Init@2026", roleIds: [roleByCode["user-manager"].id] },
    })).json;
    const tTempMgr = await login("temp.mgr@sis.hust.edu.vn", "Init@2026");
    await apiReq(baseUrl, "DELETE", `/users/${tempManager.id}/roles/${roleByCode["user-manager"].id}`, { token: tAdmin });
    const t15 = await apiReq(baseUrl, "GET", "/users", { token: tTempMgr });
    record("T15", "Thu hồi vai trò có hiệu lực ngay (BR-07)", t15.status === 403 && t15.json?.error?.code === "FORBIDDEN", `${t15.status} ${t15.json?.error?.code}`);

    // T16: DELETE /users/:id by user-manager -> 403 FORBIDDEN
    const t16 = await apiReq(baseUrl, "DELETE", `/users/${createdUser.id}`, { token: tManager });
    record("T16", "DELETE /users/:id bởi user-manager", t16.status === 403 && t16.json?.error?.code === "FORBIDDEN", `${t16.status} ${t16.json?.error?.code}`);

    // T17: DELETE /users/:id by super-admin -> 204; GET -> 404; login -> 401
    const t17Del = await apiReq(baseUrl, "DELETE", `/users/${createdUser.id}`, { token: tAdmin });
    const t17Get = await apiReq(baseUrl, "GET", `/users/${createdUser.id}`, { token: tAdmin });
    const t17Login = await apiReq(baseUrl, "POST", "/auth/tokens", {
      body: { grantType: "password", email: "new.user@sis.hust.edu.vn", password: "Init@2026" },
    });
    record("T17", "DELETE /users/:id xóa mềm", t17Del.status === 204 && t17Get.status === 404 && t17Login.status === 401, `DEL=${t17Del.status}, GET=${t17Get.status}, LOGIN=${t17Login.status}`);

    // T18: GET /users/abc -> 404 USER_NOT_FOUND (not 500)
    const t18 = await apiReq(baseUrl, "GET", "/users/abc", { token: tAdmin });
    record("T18", "GET /users/abc ID sai định dạng", t18.status === 404 && t18.json?.error?.code === "USER_NOT_FOUND", `${t18.status} ${t18.json?.error?.code}`);

    // T19: POST /roles duplicate code -> 409 ROLE_CODE_EXISTS
    const t19 = await apiReq(baseUrl, "POST", "/roles", {
      token: tAdmin,
      body: { code: "tro-giang", name: "Trùng mã", permissions: ["users:read"] },
    });
    record("T19", "POST /roles mã trùng", t19.status === 409 && t19.json?.error?.code === "ROLE_CODE_EXISTS", `${t19.status} ${t19.json?.error?.code}`);

    // T20: PUT /roles/<member>/permissions -> 409 SYSTEM_ROLE_PROTECTED
    const t20 = await apiReq(baseUrl, "PUT", `/roles/${roleByCode["member"].id}/permissions`, {
      token: tAdmin,
      body: { permissions: ["users:read"] },
    });
    record("T20", "PUT /roles/<member>/permissions vai trò hệ thống", t20.status === 409 && t20.json?.error?.code === "SYSTEM_ROLE_PROTECTED", `${t20.status} ${t20.json?.error?.code}`);

    // T21: DELETE /roles/<in-use custom role> -> 409 ROLE_IN_USE
    const t21 = await apiReq(baseUrl, "DELETE", `/roles/${roleByCode["tro-giang"].id}`, { token: tAdmin });
    record("T21", "DELETE /roles/<đang dùng>", t21.status === 409 && t21.json?.error?.code === "ROLE_IN_USE", `${t21.status} ${t21.json?.error?.code}`);

    // T22: PUT /roles/:id/permissions with "users:fly" -> 400 PERMISSION_NOT_FOUND
    const t22 = await apiReq(baseUrl, "PUT", `/roles/${roleByCode["tro-giang"].id}/permissions`, {
      token: tAdmin,
      body: { permissions: ["users:fly"] },
    });
    record("T22", "PUT /roles/:id/permissions mã quyền không tồn tại", t22.status === 400 && t22.json?.error?.code === "PERMISSION_NOT_FOUND", `${t22.status} ${t22.json?.error?.code}`);

    // T23: Forged header X-User-Role: admin with member token -> still 403
    const t23 = await apiReq(baseUrl, "GET", "/users", {
      token: tMember,
      headers: { "X-User-Role": "admin" },
    });
    record("T23", "Giả mạo header X-User-Role: admin (BR-09)", t23.status === 403 && t23.json?.error?.code === "FORBIDDEN", `${t23.status} ${t23.json?.error?.code}`);

    // T24: POST /users malformed JSON -> 400 MALFORMED_JSON
    const t24 = await apiReq(baseUrl, "POST", "/users", {
      token: tManager,
      rawBody: '{"email": "broken-json"',
    });
    record("T24", "POST /users JSON hỏng", t24.status === 400 && t24.json?.error?.code === "MALFORMED_JSON", `${t24.status} ${t24.json?.error?.code}`);

    // Bonus tests
    const b1 = await apiReq(baseUrl, "PATCH", "/me", { token: tMember, body: { phone: "+84905556677" } });
    record("B01", "Bonus PATCH /me", b1.status === 200 && b1.json?.phone === "+84905556677", `${b1.status} phone=${b1.json?.phone}`);

    const b2 = await apiReq(baseUrl, "PUT", "/me/password", {
      token: tMember,
      body: { currentPassword: "User@2026", newPassword: "NewUser@2026" },
    });
    record("B02", "Bonus PUT /me/password", b2.status === 204, `${b2.status}`);

    const b3 = await apiReq(baseUrl, "GET", `/users/${meManager.id}/permissions`, { token: tAdmin });
    record("B03", "Bonus GET /users/:id/permissions", b3.status === 200 && b3.json?.data?.length === 6, `${b3.status}, perms=${b3.json?.data?.length}`);

    const b4 = await apiReq(baseUrl, "GET", `/roles/${roleByCode["tro-giang"].id}/users`, { token: tAdmin });
    record("B04", "Bonus GET /roles/:id/users", b4.status === 200 && b4.json?.meta?.totalItems === 1, `${b4.status}, users=${b4.json?.meta?.totalItems}`);

    const b5a = await apiReq(baseUrl, "GET", "/permissions", { token: tAdmin });
    const b5b = await apiReq(baseUrl, "GET", "/permissions", {
      token: tAdmin,
      headers: { "If-None-Match": b5a.headers.etag },
    });
    record("B05", "Bonus GET /permissions ETag & 304", b5a.status === 200 && !!b5a.headers.etag && b5b.status === 304, `first=${b5a.status} (ETag=${b5a.headers.etag}), second=${b5b.status}`);

    // CORS preflight check
    const corsPre = await apiReq(baseUrl, "OPTIONS", `/users/${meManager.id}`, {
      headers: {
        Origin: "http://127.0.0.1:5500",
        "Access-Control-Request-Method": "PATCH",
        "Access-Control-Request-Headers": "authorization,content-type",
      },
    });
    record("CORS", "Preflight OPTIONS PATCH", corsPre.status === 204 && corsPre.headers["access-control-allow-origin"] === "http://127.0.0.1:5500", `${corsPre.status}, ACAO=${corsPre.headers["access-control-allow-origin"]}`, { corsHeaders: corsPre.headers });

    // Metrics
    const mLogin = await apiReq(baseUrl, "POST", "/auth/tokens", {
      body: { grantType: "password", email: "202416209@sis.hust.edu.vn", password: "Admin@2026" },
    });
    const mLim10 = await apiReq(baseUrl, "GET", "/users?page=1&limit=10", { token: tAdmin });
    const mLim100 = await apiReq(baseUrl, "GET", "/users?page=1&limit=100", { token: tAdmin });

    const outPath = path.join(__dirname, "..", "test_results.json");
    fs.writeFileSync(
      outPath,
      JSON.stringify(
        {
          timestamp: new Date().toISOString(),
          summary: {
            total: results.length,
            passed: results.filter((r) => r.pass).length,
            failed: results.filter((r) => !r.pass).length,
          },
          metrics: {
            loginMs: mLogin.ms,
            limit10: { ms: mLim10.ms, bytes: mLim10.bytes },
            limit100: { ms: mLim100.ms, bytes: mLim100.bytes },
          },
          results,
        },
        null,
        2
      )
    );

    const failedCount = results.filter((r) => !r.pass).length;
    console.log(`\nSummary: ${results.length - failedCount}/${results.length} passed.`);
    if (failedCount > 0) process.exitCode = 1;
  } finally {
    server.close();
    await mongoose.disconnect();
    await mongod.stop();
  }
}

runTests();
