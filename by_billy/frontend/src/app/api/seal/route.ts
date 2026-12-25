import { NextRequest, NextResponse } from "next/server";
import { forward, sessionGate } from "@/lib/session";

export async function POST(req: NextRequest) {
  const gate = sessionGate(req);
  if (!gate.ok) return gate.response;
  const size = Number(req.headers.get("content-length"));
  if (!Number.isSafeInteger(size) || size <= 0 || size > 50 * 1024 * 1024) {
    return NextResponse.json({ detail: "File is too large" }, { status: 413 });
  }
  return forward(req, "/seal", gate.token, { method: "POST", body: await req.formData() });
}
