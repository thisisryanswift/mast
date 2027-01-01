// Rendered checks of DESIGN.md §3 on real pages: errors, overflow, hit targets, and focus.
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { newContext, open } from "./browser.mjs";

const VIEWPORTS = [
  { name: "desktop", viewport: { width: 1440, height: 900 }, minTarget: 24 },
  { name: "mobile", viewport: { width: 375, height: 812 }, minTarget: 44 },
];
const THEMES = [
  { name: "light", palette: "vellum" },
  { name: "dark", palette: "slate" },
];
const MAX_TABS = 400;

/**
 * Controls under 44px on mobile that the UI still has to fix. They are reported as known and
 * do not fail the audit unless they shrink below `size`, their smaller side. Remove an entry
 * once its control is fixed; never add one for new UI.
 */
const KNOWN_SMALL_TARGETS = [
  { page: "login", size: 40, labels: ["Username", "Password"] },
  { page: "login", size: 36, labels: ["Show password"] },
  ...["approvals", "approve"].flatMap((page) => [
    { page, size: 40, labels: ["Approve Once", "Lease 15m", "Lease 1h", "Deny", "Promote to Allow…"] },
    { page, size: 36, labels: ["Call hash (SHA-512)", "Raw JSON", "Copy"] },
  ]),
  { page: "approvals-tab-history", size: 35, labels: ["All"] },
];

/** Key pages, with text that only shows once their data has loaded. */
const keyRoutes = (pendingApprovalId) => [
  { path: "/login", signedOut: true, shows: "Username" },
  { path: "/approvals", shows: "create_dns_record" },
  { path: "/approvals?tab=history" },
  { path: "/approvals?tab=channels", shows: "On-call phone" },
  { path: `/approve/${pendingApprovalId}`, name: "approve", shows: "create_dns_record" },
  { path: "/services", shows: "GitHub MCP" },
  { path: "/vaults", shows: "Team Ops" },
  { path: "/vaults/team-ops/services", shows: "DNS MCP" },
  { path: "/bundles", shows: "Daily Ops" },
  { path: "/agents", shows: "Workstation CLI" },
  { path: "/grants", shows: "github-mcp" },
  { path: "/users", shows: "Navigator" },
  { path: "/audit", shows: "mcp.tool_call" },
  { path: "/account", shows: "Passkeys" },
];

/**
 * Checks every page in each viewport and theme. Returns one entry per page and combination,
 * with its `findings` and how many `known` ones it left out.
 */
export async function audit(browser, site, { route, shotsDir, pendingApprovalId }) {
  const routes = route ? [{ path: route, signedOut: route.startsWith("/login") }] : keyRoutes(pendingApprovalId);
  if (shotsDir) await mkdir(shotsDir, { recursive: true });
  const combinations = VIEWPORTS.flatMap((size) => THEMES.map((theme) => ({ size, theme })));
  const results = await Promise.all(
    combinations.map(async ({ size, theme }) => {
      const options = { viewport: size.viewport, theme: theme.name };
      const signedIn = await newContext(browser, site, options);
      const signedOut = await newContext(browser, { ...site, session: undefined }, options);
      const entries = [];
      for (const target of routes) {
        const page = await (target.signedOut ? signedOut : signedIn).newPage();
        const where = { route: target.path, viewport: size.name, theme: theme.name };
        const shot = shotsDir && join(shotsDir, `${slug(target)}-${size.name}-${theme.name}.png`);
        entries.push({ ...where, ...(await auditPage(page, site.origin, target, { size, theme, shot })) });
        await page.close();
      }
      return entries;
    }),
  );
  return results.flat();
}

const slug = ({ name, path }) => name ?? (path.replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "") || "root");

async function auditPage(page, origin, target, { size, theme, shot }) {
  const findings = [];
  let known = 0;
  const report = (check, detail) => findings.push({ check, detail });
  page.on("console", (message) => {
    if (message.type() === "error") report("console", message.text());
  });
  page.on("pageerror", (error) => report("page-error", error.message));
  page.on("response", (response) => {
    if (response.status() >= 500) report("http-5xx", `${response.status()} ${new URL(response.url()).pathname}`);
  });
  page.on("requestfailed", (request) => {
    // Leaving a page aborts its requests, such as the Approval Request stream.
    const reason = request.failure()?.errorText;
    if (reason !== "net::ERR_ABORTED") report("request-failed", `${reason} ${new URL(request.url()).pathname}`);
  });

  try {
    await open(page, `${origin}${target.path}`, target);
    const requested = new URL(target.path, origin).pathname;
    const landed = new URL(page.url()).pathname;
    if (landed !== requested && requested !== "/") report("navigation", `landed on ${landed}`);
    const palette = await page.evaluate(() => document.documentElement.dataset.theme);
    if (palette !== theme.palette) report("theme", `expected ${theme.palette}, got ${palette}`);
    if (shot) await page.screenshot({ path: shot });
    for (const detail of await page.evaluate(findOverflow)) report("overflow", detail);
    for (const small of await page.evaluate(findSmallTargets, size.minTarget)) {
      if (size.name === "mobile" && isKnown(target, small)) known++;
      else report("touch-target", `"${small.label}" is ${small.width}x${small.height}, under ${size.minTarget}`);
    }
    for (const detail of await findHiddenFocus(page)) report("focus", detail);
  } catch (error) {
    report("not-rendered", error.message.split("\n")[0]);
    if (shot) await page.screenshot({ path: shot });
  }
  return { findings, known };
}

const isKnown = (target, { label, width, height }) =>
  KNOWN_SMALL_TARGETS.some(
    (entry) => entry.page === slug(target) && entry.labels.includes(label) && Math.min(width, height) >= entry.size,
  );

// The functions below run in the page, so each one is self-contained.

function findOverflow() {
  const { scrollWidth } = document.documentElement;
  if (scrollWidth <= window.innerWidth) return [];
  const widest = [...document.body.querySelectorAll("*")]
    .map((element) => ({ element, right: element.getBoundingClientRect().right }))
    .sort((a, b) => b.right - a.right)[0];
  const name = `${widest.element.tagName.toLowerCase()} "${widest.element.textContent.trim().slice(0, 40)}"`;
  return [`scrollWidth ${scrollWidth} > ${window.innerWidth}, widest is ${name}`];
}

function findSmallTargets(minimum) {
  const roles = ["button", "link", "tab", "checkbox", "radio", "switch", "option", "menuitem", "combobox"];
  const controls = ["a[href]", "button", "input:not([type=hidden])", "select", "textarea", "summary"];
  const selector = [...controls, ...roles.map((role) => `[role=${role}]`)].join();
  const targets = [...document.querySelectorAll(selector)]
    .filter((element) => element.checkVisibility({ visibilityProperty: true }))
    .map((element) => {
      // A click on its label toggles a checkbox or radio button, so the label is the target.
      const toggle = element.matches("input[type=checkbox], input[type=radio]");
      const boxes = [element, ...(toggle ? element.labels : [])].map((target) => target.getBoundingClientRect());
      return { element, box: boxes.reduce((a, b) => (b.width * b.height > a.width * a.height ? b : a)) };
    });
  const isSmall = ({ box }) => Math.min(box.width, box.height) < minimum - 0.5;

  // WCAG 2.5.8 exempts links inside a sentence, whose height is the line's.
  const inSentence = ({ element }) =>
    getComputedStyle(element).display === "inline" &&
    [...element.parentElement.childNodes].some((node) => node.nodeType === Node.TEXT_NODE && node.data.trim());

  // It also exempts small targets with room around them: a 24px circle on the center of each
  // touches no other target, nor the circle of another small one. Only 24px is WCAG's size.
  const center = ({ box }) => ({ x: box.left + box.width / 2, y: box.top + box.height / 2 });
  const isSpaced = (target) => {
    const { x, y } = center(target);
    return targets.every((other) => {
      if (other === target || other.element.contains(target.element) || target.element.contains(other.element)) {
        return true;
      }
      const { box } = other;
      const nearest = { x: Math.min(Math.max(x, box.left), box.right), y: Math.min(Math.max(y, box.top), box.bottom) };
      if (Math.hypot(nearest.x - x, nearest.y - y) < 12) return false;
      const c = center(other);
      return !isSmall(other) || Math.hypot(c.x - x, c.y - y) >= 24;
    });
  };

  return targets
    .filter((target) => isSmall(target) && !inSentence(target) && !(minimum === 24 && isSpaced(target)))
    .map(({ element, box }) => ({
      label: (
        element.getAttribute("aria-label") ||
        element.textContent.trim() ||
        element.labels?.[0]?.textContent.trim() ||
        element.id
      ).slice(0, 50),
      width: Math.round(box.width),
      height: Math.round(box.height),
    }));
}

/** Tabs through the whole page and looks at each focused control where the browser put it. */
async function findHiddenFocus(page) {
  const found = [];
  let outside = 0;
  for (let i = 0; i < MAX_TABS; i++) {
    await page.keyboard.press("Tab");
    const focus = await page.evaluate(inspectFocus);
    if (focus.problem) found.push(focus.problem);
    // Focus leaves the page after its last control, then starts over.
    if (focus.outside) outside++;
    if (focus.repeated || outside > 1) return i > 1 ? found : ["Tab reaches no controls"];
  }
  return [...found, `Tab did not get through the page in ${MAX_TABS} steps`];
}

function inspectFocus() {
  const element = document.activeElement;
  if (!element || element === document.body) return { outside: true };
  window.harnessFocused ??= new WeakSet();
  if (window.harnessFocused.has(element)) return { repeated: true };
  window.harnessFocused.add(element);

  // Custom radio buttons and checkboxes hide the input and draw its label.
  const drawn = element.getBoundingClientRect().width <= 1 && element.labels?.[0] ? element.labels[0] : element;
  const box = drawn.getBoundingClientRect();
  const inset = Math.min(3, box.width / 2, box.height / 2);
  const points = [
    [box.left + box.width / 2, box.top + box.height / 2],
    [box.left + inset, box.top + inset],
    [box.right - inset, box.top + inset],
    [box.left + inset, box.bottom - inset],
    [box.right - inset, box.bottom - inset],
  ];
  const stuckAncestor = (node) => {
    for (let current = node; current; current = current.parentElement) {
      if (["fixed", "sticky"].includes(getComputedStyle(current).position)) return current;
    }
    return null;
  };
  const seen = points.map(([x, y]) => {
    const top = document.elementFromPoint(x, y);
    if (!top) return "off-screen";
    const cover = drawn.contains(top) ? null : stuckAncestor(top);
    return cover && !cover.contains(drawn) ? "covered" : "visible";
  });
  // A control taller than the free area cannot show both ends at once.
  const tall = box.height > window.innerHeight / 2;
  const hidden = tall ? !seen.includes("visible") : seen.some((state) => state !== "visible");
  if (!hidden) return {};
  const label = (element.getAttribute("aria-label") || drawn.textContent.trim() || element.id).slice(0, 50);
  const state = seen.includes("covered") ? "behind sticky chrome" : "off-screen";
  const at = `y ${Math.round(box.top)} to ${Math.round(box.bottom)} of ${window.innerHeight}`;
  return { problem: `${element.tagName.toLowerCase()} "${label}" is focused ${state} (${at})` };
}
