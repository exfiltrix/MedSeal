import { NextRequest, NextResponse } from "next/server";
import { proxyAsUser } from "@/lib/session";
import { DEMO_ME, demoToken } from "@/lib/demoMode";

export async function GET(req: NextRequest) {
  if (demoToken(req.headers)) return NextResponse.json(DEMO_ME);
  return proxyAsUser(req, "/auth/me");
}
