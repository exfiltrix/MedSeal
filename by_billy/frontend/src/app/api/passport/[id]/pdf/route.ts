import { NextRequest, NextResponse } from "next/server";
import { proxyAsUser } from "@/lib/session";

export async function GET(req: NextRequest, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  if (!/^\d+$/.test(id)) return NextResponse.json({ detail: "Invalid passport ID" }, { status: 400 });
  return proxyAsUser(req, `/passport/${id}/pdf${req.nextUrl.search}`);
}
