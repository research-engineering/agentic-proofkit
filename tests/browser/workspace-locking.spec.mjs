import {expect} from "@playwright/test";
import {coverageTest, lookupTest, pagingTest, test} from "./workspace-test-harness.mjs";
import {openWorkspace} from "./workspace-navigation-harness.mjs";

for (const status of [403, 409]) {
  lookupTest(`requirements content commit preserves navigation ${status} lock`, async ({lookupURL, page}) => {
    await assertLockedContentCommit(page, lookupURL, "requirements", status);
  });
  for (const view of ["diff", "graph"]) {
    pagingTest(`${view} content commit preserves navigation ${status} lock`, async ({pagingURL, page}) => {
      await assertLockedContentCommit(page, pagingURL, view, status);
    });
  }
}

for (const outcome of [200, 400]) {
  test(`pending handoff survives content refresh and releases after ${outcome}`, async ({baseURL, page}) => {
    const handoff = await holdFirstHandoff(page, outcome);
    try {
      await startPendingHandoff(page, baseURL, handoff.started);
      await page.getByRole("button", {name: "Specifications", exact: true}).click();
      await expect(page.locator("#workspace-content")).toHaveAttribute("aria-busy", "false");
      await page.getByRole("button", {name: "Select invariant", exact: true}).first().click();
      const question = page.getByRole("textbox", {name: "Question", exact: true});
      await question.fill("Second intentional question.");
      const submit = page.getByRole("button", {name: "Create handoff packet", exact: true});
      await expect(submit).toBeDisabled();
      await submit.dispatchEvent("click");
      expect(await handoff.count()).toBe(1);

      handoff.release();
      await handoff.settled();
      const packet = page.locator("#handoff-packet");
      await expect(packet).toBeEmpty();
      await expect(page.locator("#handoff-preview")).toBeEmpty();
      await expect(page.locator("#handoff-status")).toHaveText("1 source-bound target(s) selected.");
      await expect(question).toHaveValue("Second intentional question.");
      await expect(submit).toBeEnabled();
      await submit.click();
      await expect(packet).toContainText("Second intentional question.");
      expect(JSON.parse(await packet.textContent()).annotations.map(item => item.question)).toEqual(["Second intentional question."]);
      expect(await handoff.count()).toBe(2);
    } finally { handoff.release(); }
  });
}

for (const status of [403, 409]) {
  for (const first of ["handoff", "lock"]) {
    test(`pending handoff preserves ${status} authority when ${first} finishes first`, async ({baseURL, page}) => {
      const handoff = await holdFirstHandoff(page, 200);
      const lock = Promise.withResolvers();
      const lockStarted = Promise.withResolvers();
      try {
        await startPendingHandoff(page, baseURL, handoff.started);
        await page.route("**/api/v1/requirements", async route => {
          lockStarted.resolve();
          await lock.promise;
          return route.fulfill({status, body: "private refresh detail"});
        });
        await page.getByRole("button", {name: "Specifications", exact: true}).click();
        await lockStarted.promise;
        const expectLock = async () => {
          const message = status === 403 ? "Access to this workspace was denied." : "The workspace snapshot has changed.";
          await expect(page.locator("#workspace-content [role=alert]")).toHaveText(message);
        };
        const expectHandoff = async () => {
          await handoff.settled();
          await expect(page.locator("#handoff-packet")).toBeEmpty();
          await expect(page.locator("#handoff-preview")).toBeEmpty();
          await expect(page.locator("#handoff-status")).toHaveText("No source-bound text selected.");
        };
        if (first === "handoff") {
          handoff.release();
          await expectHandoff();
          lock.resolve();
          await expectLock();
        } else {
          lock.resolve();
          await expectLock();
          handoff.release();
          await expectHandoff();
        }
        const submit = page.getByRole("button", {name: "Create handoff packet", exact: true});
        await expect(submit).toBeDisabled();
        await submit.dispatchEvent("click");
        expect(await handoff.count()).toBe(1);
        await expect(page.getByRole("textbox", {name: "Question", exact: true})).toHaveValue("First pending question.");
        await expect(page.getByRole("button", {name: "Reload workspace", exact: true})).toHaveCount(status === 409 ? 1 : 0);
        await expect(page.locator("body")).not.toContainText("private refresh detail");
      } finally {
        lock.resolve();
        handoff.release();
      }
    });
  }
}

for (const [status, message] of [
  [403, "Access to this workspace was denied."],
  [409, "The workspace snapshot has changed."],
  [410, "This one-shot session has already ended. No further handoff can be created."],
]) {
  for (const refresh of [false, true]) {
    test(`handoff ${status} locks requests in the ${refresh ? "new" : "submitting"} view`, async ({baseURL, page}) => {
      const handoff = await holdFirstHandoff(page, status);
      try {
        await startPendingHandoff(page, baseURL, handoff.started);
        if (refresh) {
          await page.getByRole("button", {name: "Specifications", exact: true}).click();
          await expect(page.locator("#workspace-content")).toHaveAttribute("aria-busy", "false");
        }
        handoff.release();
        await handoff.settled();
        const submit = page.getByRole("button", {name: "Create handoff packet", exact: true});
        await expect(submit).toBeDisabled();
        expect(await page.locator("[data-protected-request]").evaluateAll(items => items.every(item => item.disabled))).toBe(true);
        await expect(page.locator("body")).toHaveAttribute("data-state", refresh ? "specifications" : "handoff-failed");
        await expect(page.locator("#handoff-preview")).toBeEmpty();
        await expect(page.locator("#handoff-packet")).toBeEmpty();
        const reason = page.locator("#workspace-recovery p");
        await expect(reason).toBeVisible();
        await expect(reason).toHaveText(message);
        if (refresh) await expect(reason).toHaveAttribute("role", "alert");
        else await page.locator("#clear-selection").click();
        await expect(page.locator("#handoff-status")).toHaveText("No source-bound text selected.");
        await expect(reason).toHaveText(message);
        await expect(page.getByRole("button", {name: "Retry", exact: true})).toHaveCount(0);
        await expect(page.getByRole("textbox", {name: "Question", exact: true})).toHaveValue("First pending question.");
        await expect(page.getByRole("button", {name: "Reload workspace", exact: true})).toHaveCount(status === 409 ? 1 : 0);
        await submit.dispatchEvent("click");
        expect(await handoff.count()).toBe(1);
        await expect(page.locator("body")).not.toContainText("private handoff detail");
      } finally { handoff.release(); }
    });
  }
}

for (const first of ["denied", "stale"]) {
  test(`a terminal denial prevents stale reload when ${first} arrives first`, async ({baseURL, page}) => {
    const handoff = await holdFirstHandoff(page, 403);
    const stale = Promise.withResolvers();
    const started = Promise.withResolvers();
    try {
      await startPendingHandoff(page, baseURL, handoff.started);
      await page.route("**/api/v1/requirements", async route => {
        started.resolve();
        await stale.promise;
        await route.fulfill({status: 409});
      });
      await page.locator('[data-view="specifications"]').click();
      await started.promise;
      const reload = page.getByRole("button", {name: "Reload workspace", exact: true});
      const reason = page.locator("#workspace-recovery p");
      if (first === "stale") {
        stale.resolve();
        await expect(reload).toBeVisible();
        await expect(reason).toHaveText("The workspace snapshot has changed.");
      }
      handoff.release();
      await handoff.settled();
      await expect(reason).toHaveText("Access to this workspace was denied.");
      stale.resolve();
      await expect(page.locator("#workspace-content")).toHaveAttribute("aria-busy", "false");
      await expect(reason).toHaveText("Access to this workspace was denied.");
      await expect(reload).toHaveCount(0);
      await expect(page.locator("#submit-question")).toBeDisabled();
    } finally { handoff.release(); stale.resolve(); }
  });
}

for (const state of ["pending", "locked", "resized"]) {
  coverageTest(`closing the evidence inspector restores toolbar focus while ${state}`, async ({compactURL, page}) => {
    const mobile = {width: 390, height: 844};
    await page.setViewportSize(mobile);
    const handoff = await holdFirstHandoff(page, 403);
    try {
      await openWorkspace(page, compactURL);
      await page.locator('[data-view="coverage"]').click();
      const ask = page.locator("[data-evidence-question]").first();
      const close = page.getByRole("button", {name: "Close inspector", exact: true});
      await ask.press("Enter");
      await expect(page.locator("dialog:modal")).toHaveCount(1);
      await page.keyboard.press("Escape");
      await expect(ask).toBeFocused();
      await ask.press("Enter");
      const question = page.locator("#annotation-question");
      await question.fill("Keep this draft.");
      await page.locator("#submit-question").click();
      await handoff.started;
      if (state === "locked") {
        handoff.release();
        await handoff.settled();
        await expect(page.locator("#handoff-status")).toHaveText("Access to this workspace was denied.");
      }
      await expect(ask).toBeDisabled();
      if (state === "resized") {
        await page.setViewportSize({width: 1440, height: 900});
        await expect(page.locator("dialog:modal")).toHaveCount(0);
        await question.focus();
        await page.setViewportSize(mobile);
      } else if (state === "locked") await close.click();
      else await page.keyboard.press("Escape");
      await expect(page.locator("dialog:modal")).toHaveCount(0);
      await expect(page.locator("#open-inspector")).toBeFocused();
      await expect(question).toHaveValue("Keep this draft.");
      await expect(page.locator("#submit-question")).toBeDisabled();
      handoff.release();
      await handoff.settled();
      await expect(page.locator("#open-inspector")).toBeFocused();
      expect(await handoff.count()).toBe(1);
    } finally { handoff.release(); }
  });
}

async function holdFirstHandoff(page, outcome) {
  const barrier = Promise.withResolvers();
  const started = Promise.withResolvers();
  await page.addInitScript(() => {
    const nativeFetch = globalThis.fetch.bind(globalThis);
    globalThis.__handoffFetchCount = 0;
    globalThis.__handoffSettled = 0;
    globalThis.fetch = async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.url, location.href);
      if (url.pathname !== "/api/v1/handoff") return nativeFetch(input, init);
      globalThis.__handoffFetchCount += 1;
      const response = await nativeFetch(input, init);
      const settled = () => setTimeout(() => { globalThis.__handoffSettled++; }, 0);
      if (!response.ok) settled();
      else {
        const read = response.text.bind(response);
        response.text = async () => { const text = await read(); settled(); return text; };
      }
      return response;
    };
  });
  let count = 0;
  await page.route("**/api/v1/handoff", async route => {
    count += 1;
    if (count !== 1) return route.continue();
    const response = outcome === 200 ? await route.fetch() : outcome === 400 ?
      await route.fetch({postData: {...route.request().postDataJSON(), annotations: []}}) : null;
    if (response) expect(response.status()).toBe(outcome);
    started.resolve();
    await barrier.promise;
    return response ? route.fulfill({response}) : route.fulfill({status: outcome, body: "private handoff detail"});
  });
  return {release: barrier.resolve, started: started.promise, count: () => page.evaluate(() => globalThis.__handoffFetchCount), settled: () => page.waitForFunction(() => globalThis.__handoffSettled >= 1)};
}

async function startPendingHandoff(page, url, started) {
  await page.setViewportSize({width: 1920, height: 1080});
  await openWorkspace(page, url);
  const select = page.getByRole("button", {name: "Select invariant", exact: true}).first();
  await expect(select).toBeVisible();
  await select.click();
  await page.getByRole("textbox", {name: "Question", exact: true}).fill("First pending question.");
  const submit = page.getByRole("button", {name: "Create handoff packet", exact: true});
  await submit.click();
  await started;
  await expect(submit).toBeDisabled();
}

async function assertLockedContentCommit(page, url, view, status) {
  let releaseNavigation;
  const navigationBarrier = new Promise(resolve => { releaseNavigation = resolve; });
  let releaseContent;
  const contentBarrier = new Promise(resolve => { releaseContent = resolve; });
  let contentStarted;
  const started = new Promise(resolve => { contentStarted = resolve; });
  await page.addInitScript(() => {
    const nativeFetch = globalThis.fetch.bind(globalThis);
    globalThis.__protectedFetchCount = 0;
    globalThis.fetch = (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.url, location.href);
      if (url.pathname.startsWith("/api/")) globalThis.__protectedFetchCount += 1;
      return nativeFetch(input, init);
    };
  });
  await page.route("**/api/v1/navigation", async route => {
    await navigationBarrier;
    return route.fulfill({status, body: "private navigation detail"});
  });
  await page.route(`**/api/v1/${view}`, async route => {
    const body = route.request().postDataJSON();
    const query = view === "requirements" ? body.query : {
      ...body.query, maxRecords: 1, ...view === "graph" ? {maxEdges: 1} : {},
    };
    const response = await route.fetch({postData: {...body, query}});
    const delayed = view === "requirements" ? query.offset === 64 :
      query.offset === 1 && (view !== "graph" || query.edgeOffset === 1);
    if (delayed) {
      contentStarted();
      await contentBarrier;
    }
    return route.fulfill({response});
  });
  try {
    await openWorkspace(page, url);
    await expect(page.locator("#workspace-content [data-requirement-id]").first()).toBeVisible();
    await page.getByRole("textbox", {name: "Question", exact: true}).fill("Keep this local question.");
    if (view !== "requirements") {
      await page.getByRole("button", {name: view === "diff" ? "Diff" : "Traceability", exact: true}).click();
    }
    await page.getByRole("button", {name: `Next ${view === "requirements" ? "specifications" : view} page`, exact: true}).click();
    if (view === "graph") await page.getByRole("button", {name: "Next graph relation page", exact: true}).click();
    await started;
    releaseNavigation();
    const message = status === 403 ? "Access to this workspace was denied." : "The workspace snapshot has changed.";
    await expect(page.locator("#spec-navigation [role=alert]")).toHaveText(message);
    releaseContent();
    await expect(page.locator("#workspace-content")).toHaveAttribute("aria-busy", "false");
    await expect(page.getByRole("button", {name: `Previous ${view === "requirements" ? "specifications" : view} page`, exact: true})).toBeVisible();
    if (view === "requirements") {
      await expect(page.locator("#workspace-content [data-requirement-id]")).toHaveCount(64);
      await expect(page.locator("#workspace-content [data-requirement-id]").first()).toHaveAttribute("data-requirement-id", "REQ-B-063");
    } else if (view === "diff") {
      await expect(page.locator("#workspace-content article > p").first()).toHaveText("/requirements/REQ-CONSUMER-001/riskClass");
    } else {
      await expect(page.getByRole("button", {name: "Previous graph relation page", exact: true})).toBeVisible();
      await expect(page.getByRole("list", {name: "Admitted traceability edges"}).locator(":scope > li")).toHaveCount(1);
    }
    const controls = page.locator("[data-protected-request]");
    expect(await controls.evaluateAll(elements => elements.filter(element => !element.disabled).map(element => element.textContent))).toEqual([]);
    const before = await page.evaluate(() => globalThis.__protectedFetchCount);
    await controls.evaluateAll(elements => { for (const element of elements) element.click(); });
    expect(await page.evaluate(() => globalThis.__protectedFetchCount)).toBe(before);
    await expect(page.getByRole("textbox", {name: "Question", exact: true})).toHaveValue("Keep this local question.");
    await page.getByRole("textbox", {name: "Question", exact: true}).fill("Local draft still editable.");
    await expect(page.getByRole("button", {name: "Reload workspace", exact: true})).toHaveCount(status === 409 ? 1 : 0);
    await expect(page.locator("body")).not.toContainText("private navigation detail");
  } finally {
    releaseNavigation();
    releaseContent();
  }
}
