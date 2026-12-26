import {readFile} from "node:fs/promises";
import {createHash} from "node:crypto";
import {expect} from "@playwright/test";
import {staticViewTest as test} from "./workspace-test-harness.mjs";
import {emulateMediaInEffect, openWorkspace} from "./workspace-navigation-harness.mjs";

const heading = "Requirement Source View: browser.fixture.requirements";
const treeHeading = "Requirement Spec Tree View: browser.fixture.tree";

test("static filters preserve every node role, source kind and overlay in cards and table", async ({staticFilterTreeURL, page}) => {
  await openWorkspace(page, staticFilterTreeURL, treeHeading, "static-view");
  const all = ["spec.root", "spec.module", "spec.module.second"];
  const cases = [
    {fields: {}, ids: all},
    {fields: {"Node kind": "meta_spec"}, ids: ["spec.root"]},
    {fields: {"Node kind": "module_spec"}, ids: ["spec.module", "spec.module.second"]},
    {fields: {"Source role": "requirements"}, ids: all},
    {fields: {"Source role": "overview"}, ids: ["spec.root"]},
    {fields: {"Source kind": "source_id"}, ids: all},
    {fields: {"Source kind": "path_digest"}, ids: ["spec.root"]},
    {fields: {"Overlay kind": "source"}, ids: ["spec.root"]},
    {fields: {"Overlay kind": "rendered_view"}, ids: ["spec.root"]},
    {fields: {"Source role": "requirements", "Source kind": "path_digest", "Overlay kind": "source"}, ids: ["spec.root"]},
    {fields: {"Overlay kind": "source"}, query: "Unrelated module", ids: []},
    {fields: {}, ids: all},
  ];
  for (const mode of ["cards", "table"]) {
    await page.getByLabel("View", {exact: true}).selectOption(mode);
    for (const item of cases) {
      for (const label of ["Node kind", "Source role", "Source kind", "Overlay kind"]) {
        await page.getByLabel(label, {exact: true}).selectOption(item.fields[label] ?? "");
      }
      await page.getByRole("searchbox").fill(item.query ?? "");
      const records = page.locator(mode === "cards" ? "[data-proofkit-card]:visible .proofkit-id" : "[data-proofkit-table-row]:visible td:first-child");
      await expect(records, JSON.stringify({mode, ...item})).toHaveText(item.ids);
      await expect(page.locator("#proofkit-visible-count")).toHaveText(String(item.ids.length));
    }
    const kind = page.getByLabel("Node kind", {exact: true});
    await expect(kind).toHaveAccessibleName("Node kind");
    await kind.focus();
    await kind.selectOption("module_spec");
    await expect(kind).toBeFocused();
    await expect(page.locator("#proofkit-visible-count")).toHaveText("2");
    await page.keyboard.press("Tab");
    await expect(page.getByLabel("Source role", {exact: true})).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(kind).toBeFocused();
    await kind.selectOption("");
    await expect(page.locator("#proofkit-visible-count")).toHaveText("3");
  }
  const toggle = page.getByLabel("Show IDs", {exact: true});
  const rows = page.locator("[data-proofkit-table-row]:visible");
  const nodeHeader = page.getByRole("columnheader", {name: "Node", exact: true});
  await expect(nodeHeader).toBeVisible();
  await toggle.uncheck();
  await expect(nodeHeader).toHaveCount(0);
  await expect(rows.locator("td:first-child:visible")).toHaveCount(0);
  await expect(rows).toHaveCount(3);
  await expect(page.getByRole("columnheader")).toHaveText(["Label", "Kind", "Depth", "Source refs", "Overlays"]);
  await expect(rows.getByRole("cell")).toHaveCount(15);
  await page.getByRole("searchbox").fill("spec.module.second");
  await expect(rows).toHaveCount(1);
  await expect(rows.getByRole("cell").first()).toHaveText("Second module");
  await page.getByLabel("View", {exact: true}).selectOption("cards");
  await expect(page.locator("[data-proofkit-card]:visible .proofkit-id")).toBeHidden();
  await expect(page.locator("[data-proofkit-card]:visible .proofkit-title")).toHaveText("Second module");
  await toggle.check();
  await expect(page.locator("[data-proofkit-card]:visible .proofkit-id:visible")).toHaveText("spec.module.second");
  await page.getByLabel("View", {exact: true}).selectOption("table");
  await expect(nodeHeader).toBeVisible();
  await expect(rows.getByRole("cell").first()).toHaveText("spec.module.second");
  await page.getByRole("searchbox").clear();
  await expect(rows.locator("td:first-child:visible")).toHaveText(all);
});

test("static hierarchy reveals the named sibling and preserves kind-group navigation", async ({staticFilterTreeURL, page}) => {
  await openWorkspace(page, staticFilterTreeURL, treeHeading, "static-view");
  const hierarchy = page.locator(".hierarchy");
  const link = hierarchy.getByRole("link", {name: "Second module", exact: true});
  const href = await link.getAttribute("href");
  expect(href).toMatch(/^#proofkit-/);
  const target = page.locator(href);
  await expect(target.locator("h2 > .proofkit-id")).toHaveText("spec.module.second");
  await page.getByRole("searchbox").fill("Unrelated module");
  await expect(target).toBeHidden();
  await expect(page.locator("#proofkit-visible-count")).toHaveText("1");
  await link.click();
  await expect(target).toBeVisible();
  await expect(page.getByRole("searchbox")).toHaveValue("");
  await expect(page.locator("#proofkit-visible-count")).toHaveText("3");

  await page.getByLabel("View", {exact: true}).selectOption("table");
  await page.getByLabel("Node kind", {exact: true}).selectOption("meta_spec");
  await link.click();
  await expect(page.getByLabel("View", {exact: true})).toHaveValue("cards");
  await expect(page.getByLabel("Node kind", {exact: true})).toHaveValue("");
  await expect(target).toBeVisible();

  const groupLink = hierarchy.getByRole("link", {name: "module_spec", exact: true});
  const group = page.locator(await groupLink.getAttribute("href"));
  await page.getByRole("searchbox").fill("no-such-node");
  await expect(group).toBeHidden();
  await groupLink.click();
  await expect(group).toBeVisible();
  await expect(group.locator("[data-proofkit-card] > h2 > .proofkit-id")).toHaveText(["spec.module", "spec.module.second"]);
  await expect(page.getByRole("searchbox")).toHaveValue("");

  const mode = page.getByLabel("View", {exact: true});
  const kind = page.getByLabel("Node kind", {exact: true});
  await mode.selectOption("table");
  await kind.selectOption("meta_spec");
  await page.evaluate(() => history.back());
  await expect.poll(() => new URL(page.url()).hash).toBe(href);
  await expect(target).toBeVisible();
  await expect(mode).toHaveValue("cards");
  await expect(kind).toHaveValue("");

  await kind.selectOption("module_spec");
  const groupHref = await groupLink.getAttribute("href");
  await page.evaluate(() => history.forward());
  await expect.poll(() => new URL(page.url()).hash).toBe(groupHref);
  await expect(group).toBeVisible();
  await expect(kind).toHaveValue("module_spec");
});

test("static CSP admits the exact embedded script and blocks a different inline script with an allowed control", async ({staticViewURL, page, request}) => {
  const actual = await request.get(staticViewURL);
  expect(actual.status()).toBe(200);
  const actualHTML = await actual.text();
  const scripts = [...actualHTML.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)];
  expect(scripts).toHaveLength(1);
  expect(scripts[0][1]).toBe("");
  const source = await readFile(new URL("../../internal/kernel/browserdoc/browser.js", import.meta.url));
  expect(Buffer.from(scripts[0][2])).toEqual(source);
  const digest = createHash("sha256").update(scripts[0][2]).digest("base64");
  const expectedCSP = `default-src 'none'; script-src 'sha256-${digest}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
  expect(actual.headers()["content-security-policy"]).toBe(expectedCSP);

  const otherScript = 'document.body.setAttribute("data-unapproved-script", "executed");';
  const otherDigest = createHash("sha256").update(otherScript).digest("base64");
  expect(otherDigest).not.toBe(digest);
  const body = actualHTML.replace("</body>", `<script>${otherScript}</script></body>`);
  expect(body).not.toBe(actualHTML);
  for (const allowOther of [false, true]) {
    const policy = allowOther
      ? expectedCSP.replace("; style-src", ` 'sha256-${otherDigest}'; style-src`)
      : expectedCSP;
    await page.route(staticViewURL, (route) => route.fulfill({
      response: actual, body, headers: {...actual.headers(), "content-security-policy": policy},
    }));
    try {
      await openWorkspace(page, staticViewURL, heading, allowOther ? "static-script-probe" : "static-view");
      await expect(page.locator("script")).toHaveCount(2);
      await expect(page.getByRole("heading", {name: heading, exact: true})).toBeVisible();
      if (allowOther) await expect(page.locator("body")).toHaveAttribute("data-unapproved-script", "executed");
      else await expect(page.locator("body")).not.toHaveAttribute("data-unapproved-script", "executed");
      // User interactions witness the embedded script in both otherwise equal pages.
      await page.getByRole("searchbox").fill("no-such-record");
      await expect(page.locator("#proofkit-visible-count")).toHaveText("0");
      await page.getByLabel("Show IDs", {exact: true}).uncheck();
      await expect(page.locator("html")).toHaveAttribute("data-show-ids", "false");
    } finally {
      await page.unroute(staticViewURL);
    }
  }
});

test("static navigation rejects a different syntactically valid script hash", async ({staticViewURL, page, request}) => {
  const actual = await request.get(staticViewURL);
  const digest = createHash("sha256").update("different script").digest("base64");
  const wrongCSP = `default-src 'none'; script-src 'sha256-${digest}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
  expect(actual.headers()["content-security-policy"]).not.toBe(wrongCSP);
  await page.route(staticViewURL, (route) => route.fulfill({
    response: actual, headers: {...actual.headers(), "content-security-policy": wrongCSP},
  }));
  try {
    await expect(openWorkspace(page, staticViewURL, heading, "static-view")).rejects.toThrow("Workspace navigation did not return a successful response");
  } finally {
    await page.unroute(staticViewURL);
  }
});

test("static exact Unicode and ASCII search preserves cards/table parity without normalization", async ({staticViewURL, page}) => {
  await openWorkspace(page, staticViewURL, heading, "static-view");
  const cases = [
    ["\u039f\u0394\u039f\u03a3", ["REQ-CONSUMER-001"]],
    ["\u03bf\u03b4\u03bf\u03c2", ["REQ-CONSUMER-001"]],
    ["\u0130stanbul", ["REQ-STATIC-1"]],
    ["i\u0307stanbul", ["REQ-STATIC-1"]],
    ["istanbul", []],
    ["  aScIi nEeDlE  ", ["REQ-STATIC-2"]],
    ["needle", ["REQ-STATIC-2"]],
    ["Caf\u00e9", ["REQ-STATIC-3"]],
    ["Cafe\u0301", ["REQ-STATIC-4"]],
    ["no-such-record", []],
    ["", ["REQ-CONSUMER-001", "REQ-STATIC-1", "REQ-STATIC-2", "REQ-STATIC-3", "REQ-STATIC-4"]],
  ];
  for (const [query, ids] of cases) {
    await page.getByRole("searchbox").fill(query);
    for (const mode of ["cards", "table"]) {
      await page.getByLabel("View", {exact: true}).selectOption(mode);
      await expect(page.locator(mode === "cards" ? "[data-proofkit-card]:visible .proofkit-id" : "[data-proofkit-table-row]:visible td:first-child")).toHaveText(ids);
      await expect(page.locator("#proofkit-visible-count")).toHaveText(String(ids.length));
    }
  }
  await page.getByRole("searchbox").fill("\u0130stanbul");
  await page.getByLabel("Owner", {exact: true}).selectOption("browser.fixture.owner");
  await expect(page.locator("#proofkit-visible-count")).toHaveText("0");
  await page.getByLabel("Owner", {exact: true}).selectOption("browser.fixture.other");
  await expect(page.locator("#proofkit-visible-count")).toHaveText("1");
});

test("static filtering preserves manual disclosures and explicit bulk control still works", async ({staticViewURL, page}) => {
  await openWorkspace(page, staticViewURL, heading, "static-view");
  const details = page.locator("details");
  const first = details.first();
  const second = details.nth(1);
  expect(await details.count()).toBeGreaterThan(1);
  await first.locator("summary").first().click();
  await expect(first).toHaveJSProperty("open", true);
  await expect(second).toHaveJSProperty("open", false);
  for (const query of ["\u039f\u0394\u039f\u03a3", "no-such-record", ""]) {
    await page.getByRole("searchbox").fill(query);
    await expect(first).toHaveJSProperty("open", true);
    await expect(second).toHaveJSProperty("open", false);
  }
  for (const mode of ["table", "cards"]) {
    await page.getByLabel("View", {exact: true}).selectOption(mode);
    await page.getByLabel("Show IDs", {exact: true}).uncheck();
    await expect(page.locator("html")).toHaveAttribute("data-show-ids", "false");
    await page.getByLabel("Owner", {exact: true}).selectOption("browser.fixture.other");
    await expect(first).toHaveJSProperty("open", true);
    await expect(second).toHaveJSProperty("open", false);
  }
  await page.getByLabel("Open details", {exact: true}).check();
  expect(await details.evaluateAll(nodes => nodes.every(node => node.open))).toBe(true);
  await first.locator("summary").first().click();
  await page.getByRole("searchbox").fill("ASCII");
  await page.getByLabel("Show IDs", {exact: true}).check();
  await expect(page.locator("html")).toHaveAttribute("data-show-ids", "true");
  await expect(first).toHaveJSProperty("open", false);
  await expect(second).toHaveJSProperty("open", true);
  await page.getByLabel("Open details", {exact: true}).uncheck();
  expect(await details.evaluateAll(nodes => nodes.every(node => !node.open))).toBe(true);
});

test("static hierarchy links resolve once and remain deterministic", async ({staticViewURL, page}) => {
  await openWorkspace(page, staticViewURL, heading, "static-view");
  const links = page.locator('.hierarchy a[href^="#"]');
  const hrefs = await links.evaluateAll(nodes => nodes.map(node => node.getAttribute("href")));
  expect(hrefs).toHaveLength(5);
  expect(new Set(hrefs).size).toBe(5);
  for (const href of hrefs) {
    await expect(page.locator(href)).toHaveCount(1);
    await page.locator(`.hierarchy a[href="${href}"]`).click();
    expect(new URL(page.url()).hash).toBe(href);
  }
  await openWorkspace(page, staticViewURL, heading, "static-view");
  expect(await links.evaluateAll(nodes => nodes.map(node => node.getAttribute("href")))).toEqual(hrefs);
});

for (const colorScheme of ["light", "dark"]) {
  test(`static control boundaries have computed contrast in ${colorScheme}`, async ({staticTreeURL, page}, testInfo) => {
    await openWorkspace(page, staticTreeURL, treeHeading, "static-view");
    await emulateMediaInEffect(page, {colorScheme});
    const controls = page.locator('input[type="search"], select, button');
    expect(await controls.count()).toBeGreaterThanOrEqual(4);
    const inspect = () => controls.evaluateAll(nodes => {
      function luminance(color) {
        const channels = color.match(/[\d.]+/g).slice(0, 3).map(Number).map(value => {
          const channel = value / 255;
          return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
        });
        return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
      }
      function ratio(left, right) {
        const a = luminance(left), b = luminance(right);
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      }
      return nodes.map(node => {
        const style = getComputedStyle(node);
        let parent = node.parentElement;
        while (getComputedStyle(parent).backgroundColor === "rgba(0, 0, 0, 0)") parent = parent.parentElement;
        const outside = getComputedStyle(parent).backgroundColor;
        return {tag: node.tagName, border: style.borderTopColor, inside: style.backgroundColor, outside,
          insideRatio: ratio(style.borderTopColor, style.backgroundColor), outsideRatio: ratio(style.borderTopColor, outside),
          textRatio: ratio(style.color, style.backgroundColor), borderWidth: parseFloat(style.borderTopWidth)};
      });
    });
    const normal = await inspect();
    for (const control of normal) {
      expect(control.borderWidth).toBeGreaterThan(0);
      expect(control.insideRatio, JSON.stringify(control)).toBeGreaterThanOrEqual(3);
      expect(control.outsideRatio, JSON.stringify(control)).toBeGreaterThanOrEqual(3);
      expect(control.textRatio, JSON.stringify(control)).toBeGreaterThanOrEqual(4.5);
    }
    await page.getByRole("button").first().hover();
    const hover = await inspect();
    for (const control of hover) {
      expect(control.insideRatio, JSON.stringify(control)).toBeGreaterThanOrEqual(3);
      expect(control.outsideRatio, JSON.stringify(control)).toBeGreaterThanOrEqual(3);
    }
    await page.getByRole("searchbox").focus();
    await expect(page.getByRole("searchbox")).toBeFocused();
    expect(await page.getByRole("searchbox").evaluate(node => {
      const style = getComputedStyle(node);
      return style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0;
    })).toBe(true);
    await testInfo.attach(`contrast-${colorScheme}`, {body: JSON.stringify({normal, hover}), contentType: "application/json"});
  });
}

test("static downloads preserve declared bytes including Unicode", async ({staticTreeURL, page}) => {
  await openWorkspace(page, staticTreeURL, treeHeading, "static-view");
  const buttons = page.locator("[data-proofkit-download]");
  await expect(buttons).toHaveCount(2);
  for (const button of await buttons.all()) {
    const expected = Buffer.from(await button.getAttribute("data-download-content"), "base64");
    const downloadEvent = page.waitForEvent("download");
    await button.click();
    const download = await downloadEvent;
    expect(download.suggestedFilename()).toBe(await button.getAttribute("data-download-file"));
    expect(await readFile(await download.path())).toEqual(expected);
    expect(expected.toString("utf8")).toContain("\u039f\u0394\u039f\u03a3 \u0130stanbul &lt;input&gt;");
  }
});

test("static search keys are lowercased only once per rendered record", async ({staticViewURL, page}) => {
  await page.addInitScript(() => {
    const lower = String.prototype.toLowerCase;
    window.staticLowerCalls = [];
    String.prototype.toLowerCase = function () {
      window.staticLowerCalls.push(String(this));
      return lower.call(this);
    };
  });
  await openWorkspace(page, staticViewURL, heading, "static-view");
  for (const query of ["ASCII", "\u0130stanbul", ""]) {
    await page.getByRole("searchbox").fill(query);
    await page.getByLabel("View", {exact: true}).selectOption("table");
    await page.getByLabel("View", {exact: true}).selectOption("cards");
  }
  const counts = await page.evaluate(() => {
    const originals = [...document.querySelectorAll("[data-search]")].map(node => node.getAttribute("data-search"));
    return [...new Set(originals)].map(text => ({
      records: originals.filter(value => value === text).length,
      lowerCalls: window.staticLowerCalls.filter(value => value === text).length,
    }));
  });
  expect(counts).toHaveLength(5);
  for (const count of counts) expect(count.lowerCalls).toBe(count.records);
});

test("a delayed search scroll respects subsequent keyboard focus and reader input", async ({staticCoverageURL, page}) => {
  await page.setViewportSize({width: 320, height: 900});
  await openWorkspace(page, staticCoverageURL, "Requirement Coverage View: proofkit.browser.coverage.view", "static-view");
  await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
  await page.getByLabel("View", {exact: true}).selectOption("table");
  await page.keyboard.press("Tab");
  for (const action of ["recover", "visible", "move-focus", "wheel", "pointerdown", "touchstart", "keydown", "click"]) {
    const result = await page.evaluate(async action => {
      const search = document.querySelector("#proofkit-search");
      const link = document.querySelector(".hierarchy a");
      const next = document.querySelector("#proofkit-view-mode");
      const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
      search.focus();
      await frame();
      link.scrollIntoView({block: "center"});
      link.focus();
      const initial = link.getBoundingClientRect();
      // Replay a pending caret scroll after focusin, before the next paint.
      if (action !== "visible") window.scrollTo(0, Math.floor(scrollY + search.getBoundingClientRect().top) - 200);
      const displaced = link.getBoundingClientRect().bottom < 0;
      if (action === "move-focus") next.focus({preventScroll: true});
      else if (action !== "recover" && action !== "visible") document.dispatchEvent(new Event(action));
      const position = scrollY;
      await frame();
      await frame();
      const box = link.getBoundingClientRect();
      return {
        startedInside: initial.top >= 0 && initial.bottom <= innerHeight,
        displaced, inside: box.top >= 0 && box.bottom <= innerHeight,
        moved: position !== scrollY,
        retained: document.activeElement === (action === "move-focus" ? next : link),
      };
    }, action);
    expect(result, action).toEqual({
      startedInside: true, displaced: action !== "visible", inside: action === "recover" || action === "visible",
      moved: action === "recover", retained: true,
    });
  }
});

test("static consumers retain unique hierarchy targets and interactive records", async ({staticTreeURL, staticProofURL, staticCoverageURL, page}) => {
  const consumers = [
    [staticTreeURL, treeHeading],
    [staticProofURL, "Requirement Proof View: proofkit.browser.coverage.binding"],
    [staticCoverageURL, "Requirement Coverage View: proofkit.browser.coverage.view"],
  ];
  for (const [url, title] of consumers) {
    await openWorkspace(page, url, title, "static-view");
    const hrefs = await page.locator('.hierarchy a[href^="#"]').evaluateAll(nodes => nodes.map(node => node.getAttribute("href")));
    expect(hrefs.length, title).toBeGreaterThan(0);
    for (const href of hrefs) await expect(page.locator(href)).toHaveCount(1);
    const ids = await page.locator("[id]").evaluateAll(nodes => nodes.map(node => node.id));
    expect(new Set(ids).size, title).toBe(ids.length);
    const cards = page.locator("[data-proofkit-card]");
    expect(await cards.count(), title).toBeGreaterThan(0);
    const detail = cards.locator("details").first();
    if (await detail.count()) {
      await detail.locator("summary").first().click();
      await expect(detail).toHaveJSProperty("open", true);
    }
    for (const mode of ["table", "cards"]) {
      await page.getByLabel("View", {exact: true}).selectOption(mode);
      await page.getByRole("searchbox").fill("no-such-record");
      await expect(page.locator("#proofkit-visible-count")).toHaveText("0");
      await page.getByRole("searchbox").fill("");
      await expect(page.locator("#proofkit-visible-count")).toHaveText(String(await cards.count()));
      if (await detail.count()) await expect(detail).toHaveJSProperty("open", true);
    }
  }
});

test("static search hides every card group without a matching record", async ({staticViewURL, page}) => {
  await openWorkspace(page, staticViewURL, heading, "static-view");
  const groups = page.locator("[data-proofkit-card-group]");
  expect(await groups.count()).toBeGreaterThan(1);
  await page.getByRole("searchbox").fill("needle");
  await expect(page.locator("[data-proofkit-card]:visible .proofkit-id")).toHaveText(["REQ-STATIC-2"]);
  const states = await groups.evaluateAll(sections => sections.map(section => ({
    matching: [...section.querySelectorAll("[data-proofkit-card]")].some(card => !card.hidden),
    hidden: section.hidden, display: getComputedStyle(section).display,
  })));
  expect(states.filter(state => state.matching)).toHaveLength(1);
  for (const state of states.filter(item => !item.matching)) expect(state).toEqual({matching: false, hidden: true, display: "none"});
  await expect(page.locator("[data-proofkit-card-group]:not(:has([data-proofkit-card]:visible)) > h2")).toHaveCount(states.length - 1);
  for (const headingLocator of await page.locator("[data-proofkit-card-group]:not(:has([data-proofkit-card]:visible)) > h2").all()) await expect(headingLocator).toBeHidden();
});
