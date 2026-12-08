const crypto = require("crypto");
const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");

const router = express.Router();
router.use(authenticate);

// P1: GET /api/v1/permissions (with Bonus ETag / 304 Not Modified support)
router.get("/", requirePermission("permissions:read"), async (req, res) => {
  const filter = {};
  if (req.query.resource) {
    filter.resource = String(req.query.resource).trim();
  }

  const perms = await Permission.find(filter).sort({ resource: 1, code: 1 });
  const data = perms.map((p) => ({
    code: p.code,
    resource: p.resource,
    action: p.action,
    description: p.description,
  }));

  const payload = { data, meta: { totalItems: data.length } };
  const etag = `"${crypto
    .createHash("sha256")
    .update(JSON.stringify(payload))
    .digest("hex")
    .slice(0, 16)}"`;

  res.set("ETag", etag);
  if (req.get("If-None-Match") === etag) {
    return res.status(304).end();
  }

  res.json(payload);
});

module.exports = router;
