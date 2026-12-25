import { NextRequest, NextResponse } from "next/server";
import { forward, isCrossSite, SESSION_COOKIE } from "@/lib/session";

export async function POST(req: NextRequest) {
  if (isCrossSite(req.method, req.headers)) {
    return NextResponse.json({ detail: "Cross-site request refused" }, { status: 403 });
  }
  const size = Number(req.headers.get("content-length"));
  if (!Number.isSafeInteger(size) || size <= 0 || size > 51 * 1024 * 1024) {
    return NextResponse.json({ detail: "File is too large" }, { status: 413 });
  }
  return forward(req, "/verify", req.cookies.get(SESSION_COOKIE)?.value, {
    method: "POST", body: await req.formData(),
  });
}
