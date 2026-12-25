import { NextRequest, NextResponse } from "next/server";
import { demoToken } from "@/lib/demoMode";
import { forward, sessionGate } from "@/lib/session";

export async function POST(req: NextRequest) {
  const gate = sessionGate(req);
  if (!gate.ok) return gate.response;
  // Demo without sign-in: the backend seals only for a person of a hospital or a gateway, and the
  // static admin token is neither, so the laptop's own gateway token is used.
  const demo = demoToken(req.headers) !== null;
  const token = demo ? process.env.MEDSEAL_DEMO_DEVICE_TOKEN : gate.token;
  if (!token) return NextResponse.json({ detail: "Not configured: set MEDSEAL_DEMO_DEVICE_TOKEN" }, { status: 503 });
  // Reject an expired cookie before attempting to buffer or parse an upload.
  if (!demo) {
    const session = await forward(req, "/auth/me", gate.token);
    if (!session.ok) return session;
  }
  const size = Number(req.headers.get("content-length"));
  if (!Number.isSafeInteger(size) || size <= 0 || size > 50 * 1024 * 1024) {
    return NextResponse.json({ detail: "File is too large" }, { status: 413 });
  }
  const body = await req.formData().catch(() => null);
  if (!body) return NextResponse.json({ detail: "Invalid multipart upload" }, { status: 415 });
  return forward(req, "/seal", token, { method: "POST", body });
}
