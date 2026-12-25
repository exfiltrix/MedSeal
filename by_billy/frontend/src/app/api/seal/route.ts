import { NextRequest, NextResponse } from "next/server";
import { forward, sessionGate } from "@/lib/session";

export async function POST(req: NextRequest) {
  const gate = sessionGate(req);
  if (!gate.ok) return gate.response;
  // Reject an expired cookie before attempting to buffer or parse an upload.
  const session = await forward(req, "/auth/me", gate.token);
  if (!session.ok) return session;
  const size = Number(req.headers.get("content-length"));
  if (!Number.isSafeInteger(size) || size <= 0 || size > 50 * 1024 * 1024) {
    return NextResponse.json({ detail: "File is too large" }, { status: 413 });
  }
  const body = await req.formData().catch(() => null);
  if (!body) return NextResponse.json({ detail: "Invalid multipart upload" }, { status: 415 });
  return forward(req, "/seal", gate.token, { method: "POST", body });
}
