// The public screenshots in docs/screenshots: light Vellum theme, 1280x900 at 2x.
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { newContext, open } from "./browser.mjs";

const PAGES = [
  { file: "services.png", path: "/services", shows: "GitHub MCP" },
  { file: "vaults.png", path: "/vaults", shows: "Team Ops" },
  { file: "agents.png", path: "/agents", shows: "Workstation CLI" },
  { file: "audit.png", path: "/audit", shows: "mcp.tool_call" },
];

/** Writes every screenshot to `outDir`, or none if a page fails. Returns the paths. */
export async function takeScreenshots(browser, site, { outDir, admin }) {
  const context = await newContext(browser, site, { viewport: { width: 1280, height: 900 }, scale: 2 });
  const capture = async (file, url, shows) => {
    const page = await context.newPage();
    await open(page, url, { shows });
    const image = await page.screenshot();
    await page.close();
    assertNoMetadata(file, image);
    return { file, image };
  };
  const shots = await Promise.all(PAGES.map(({ file, path, shows }) => capture(file, `${site.origin}${path}`, shows)));
  await admin.stepUp(); // the consent page wants a recent one
  shots.push(await capture("oauth-consent.png", await admin.consentUrl(), "Desktop MCP Client"));

  await mkdir(outDir, { recursive: true });
  return Promise.all(
    shots.map(async ({ file, image }) => {
      const path = join(outDir, file);
      await writeFile(path, image);
      return path;
    }),
  );
}

/** Same rule as scripts/check-oss-hygiene.sh: no text chunks. */
function assertNoMetadata(file, png) {
  for (let offset = 8; offset < png.length; offset += 12 + png.readUInt32BE(offset)) {
    const type = png.toString("latin1", offset + 4, offset + 8);
    if (["tEXt", "zTXt", "iTXt"].includes(type)) throw new Error(`${file} has a PNG ${type} metadata chunk`);
  }
}
