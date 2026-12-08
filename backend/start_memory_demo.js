const http = require("http");
const fs = require("fs");
const path = require("path");
const mongoose = require("mongoose");
const { MongoMemoryServer } = require("mongodb-memory-server");

process.env.JWT_SECRET = process.env.JWT_SECRET || "it4409-local-demo-secret-2026";
process.env.ACCESS_TOKEN_TTL = process.env.ACCESS_TOKEN_TTL || "3600";
process.env.CORS_ORIGINS =
  process.env.CORS_ORIGINS || "http://127.0.0.1:5500,http://localhost:5500";

const { app } = require("./server");
const { seedDatabase } = require("./seed");

async function main() {
  const mongod = await MongoMemoryServer.create();
  await mongoose.connect(mongod.getUri("it4409_rbac"));
  const stats = await seedDatabase();
  console.log("Seeded:", stats);

  const apiPort = Number(process.env.PORT || 3001);
  const apiServer = http.createServer(app);
  await new Promise((resolve) => apiServer.listen(apiPort, "127.0.0.1", resolve));
  console.log(`Backend listening on http://localhost:${apiPort}/api/v1`);

  const frontendFile = path.join(__dirname, "..", "frontend", "index.html");
  const webServer = http.createServer((req, res) => {
    const html = fs.readFileSync(frontendFile, "utf8");
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise((resolve) => webServer.listen(5500, "127.0.0.1", resolve));
  console.log("Frontend listening on http://127.0.0.1:5500");
  console.log("READY");

  const shutdown = async () => {
    apiServer.close();
    webServer.close();
    await mongoose.disconnect();
    await mongod.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
