import "@fontsource-variable/inter";
import "./globals.css";
export const metadata = {
  title: "Aegis Linux · Security overview",
  description: "Read-only Linux security audits and system intelligence",
};
export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
