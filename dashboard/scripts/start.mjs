import { cp } from "node:fs/promises";
import { parseArgs } from "node:util";

const { values } = parseArgs({ options: {
  hostname: { type: "string", short: "H" },
  port: { type: "string", short: "p" },
} });
process.env.HOSTNAME = values.hostname ?? process.env.HOSTNAME ?? "127.0.0.1";
process.env.PORT = values.port ?? process.env.PORT ?? "3000";
await cp(".next/static", ".next/standalone/.next/static", { recursive: true });
await import("../.next/standalone/server.js");
