import { collect } from "../../collector";
export async function POST(request: Request) {
  if (request.headers.get("x-aegis") !== "local")
    return new Response(null, { status: 403 });
  try {
    const { profile, scope } = await request.json();
    return Response.json(await collect(profile, scope), {
      headers: { "Cache-Control": "no-store" },
    });
  } catch {
    return Response.json({ error: "Collector unavailable" }, { status: 503 });
  }
}
