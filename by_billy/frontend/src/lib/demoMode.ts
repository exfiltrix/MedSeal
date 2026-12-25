// Server-only. Showing the product on one laptop without the sign-in step (MEDSEAL_DEMO_NO_LOGIN=1).
//
// Everyone who can open the site is then the administrator, so three things must hold together:
// - the backend is on this very machine (a deployed stack talks to another host and never gets here);
// - the page was opened as localhost (npm run demo also listens on 127.0.0.1 only, so other devices
//   on the Wi-Fi cannot connect at all: a Host header alone could be faked);
// - the backend accepts its static admin token, which it refuses to start with in production.
const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]"]);

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

export function demoToken(headers: Headers): string | null {
  const token = process.env.MEDSEAL_DEMO_ADMIN_TOKEN;
  if (process.env.MEDSEAL_DEMO_NO_LOGIN !== "1" || !token) return null;
  if (!LOCAL.has(hostOf(process.env.MEDSEAL_BACKEND_URL ?? ""))) return null;
  if (headers.has("x-forwarded-host") && !LOCAL.has(hostOf(`http://${headers.get("x-forwarded-host")}`))) return null;
  return LOCAL.has(hostOf(`http://${headers.get("host")}`)) ? token : null;
}

export const DEMO_ME = {
  id: 0,
  username: "demo",
  full_name: "",
  role: "admin",
  hospital: "",
  active: true,
  mfa: false,
  must_change_password: false,
  demo: true,
};

// An administrator has to name the hospital whose cabinet is shown; the demo has exactly one.
export const DEMO_ORG = process.env.MEDSEAL_DEMO_ORG ?? "Namangan viloyat shifoxonasi";
