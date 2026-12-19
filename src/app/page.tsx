import Dashboard from "./dashboard";
import { collect } from "./collector";
export const dynamic = "force-dynamic";
export default async function Home() {
  const data = await collect("standard").catch(() => null);
  return <Dashboard initial={data} />;
}
