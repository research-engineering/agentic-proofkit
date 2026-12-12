import {expect} from "@playwright/test";
import {cellTitle, modes, openStaticView, runOracles, schemes, staticViews, test} from "../harness/matrix-harness.mjs";

// Exercise all five table producers independently of their column metadata.
// The first column holds the card ID. Related keys in later columns remain.
async function checkIDColumn(page) {
  const toggle = page.getByLabel("Show IDs", {exact: true});
  const ids = await page.locator("[data-proofkit-card] .proofkit-id").allTextContents();
  const headers = page.getByRole("columnheader");
  const cells = page.getByRole("cell");
  const labels = await headers.allTextContents();
  const original = await cells.allTextContents();
  const column = (_, index) => index % labels.length === 0;
  expect(original.filter(column).sort()).toEqual(ids.sort());
  await toggle.uncheck();
  await expect(headers).toHaveText(labels.slice(1));
  await expect(cells).toHaveText(original.filter((value, index) => !column(value, index)));
  await toggle.check();
  await expect(headers).toHaveText(labels);
  await expect(cells).toHaveText(original);
  await toggle.blur();
}

// One cell per static view, color scheme and mode in every engine.
for (const mode of modes) {
  test.describe(mode.id, () => {
    test.use({viewport: mode.viewport, deviceScaleFactor: mode.deviceScaleFactor});
    for (const view of staticViews) {
      for (const scheme of schemes) {
        test(cellTitle(view, scheme), async ({page, matrixServers, security}, testInfo) => {
          const records = await openStaticView(page, matrixServers, view, scheme, mode);
          if (mode.id === "1440" && scheme === "light" && view.endsWith("-table")) await checkIDColumn(page);
          await runOracles(page, security, records, testInfo);
        });
      }
    }
  });
}
