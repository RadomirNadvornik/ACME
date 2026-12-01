// The pages' half of test/test_helpdesk.py: Settings → Helpdesk (Jira) (1.0.152) in Chromium -
// set up against a Jira of the test's own, every tab in English and Czech, 1400 and 390 px.
//
//   node test/helpdesk_page.js BASE_URL PASSWORD JIRA_URL TOKEN [SHOTS_DIR]
//
// Prints one line of JSON: what was seen ({errors: [...]} always there).
const { chromium } = require('playwright');

(async () => {
  const [base, pass, jira, token, shots] = process.argv.slice(2);
  const browser = await chromium.launch();
  const out = {errors: [], overflow: {}, english: []};
  const watch = (page) => {
    page.on('pageerror', (e) => out.errors.push(String(e.message || e)));
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const t = m.text();
      if (/status of 40[039]/.test(t)) return;
      out.errors.push('console: ' + t);
    });
    page.on('response', (r) => { if (r.status() === 404) out.errors.push('404 ' + r.url()); });
    page.on('dialog', async (d) => { out.errors.push('browser dialog: ' + d.message()); await d.dismiss(); });
  };
  const admin = async (lang, width) => {
    const ctx = await browser.newContext({viewport: {width, height: width < 500 ? 844 : 900}, deviceScaleFactor: 1});
    await ctx.addCookies([{name: 'acme_lang', value: lang, url: base}]);
    const page = await ctx.newPage();
    watch(page);
    await page.goto(base + '/admin/index.php');
    await page.fill('#in-name', 'tester');
    await page.type('#in-pass', pass);
    await Promise.all([page.waitForNavigation(), page.click('#in-go')]);
    await page.waitForTimeout(500);
    await page.goto(base + '/admin/index.php#settings/helpdesk');
    await page.waitForSelector('#hd-host .hd-hero', {timeout: 30000});
    await page.waitForTimeout(400);
    return page;
  };
  const tab = async (page, name) => {
    await page.click('.hd-tab[data-tab="' + name + '"]');
    await page.waitForSelector('.hd-body[data-tab="' + name + '"]', {timeout: 10000});
    await page.waitForTimeout(350);
  };
  const shot = async (page, name, full) => {
    if (!shots) return;
    await page.waitForTimeout(250);
    await page.screenshot({path: shots + '/' + name + '.png', fullPage: full !== false});
  };
  const overflow = (page) => page.evaluate(() => {
    const w = document.documentElement.clientWidth, bad = [];
    if (document.documentElement.scrollWidth > w + 1) bad.push('page ' + document.documentElement.scrollWidth + '>' + w);
    document.querySelectorAll('.hd *').forEach((n) => {
      const r = n.getBoundingClientRect();
      if (!r.width) return;
      if (n.closest('.hd-tabs')) return;
      if (r.right > w + 1 && bad.length < 8) bad.push((n.id || n.className || n.tagName) + ' ' + Math.round(r.right));
    });
    return bad;
  });
  const english = (page) => page.evaluate(() => {
    const EN = /(?<!\p{L})(the|of|and|is|for|with|when|what|ticket|tickets|problem|problems|rule|send|sent|raised|waits|every|hour|day|comment|over|back|address|quiet|storm)(?!\p{L})/iu;
    const got = [];
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = walk.nextNode())) {
      const t = n.nodeValue.trim();
      if (!t || !EN.test(t)) continue;
      const p = n.parentElement;
      if (!p || !p.closest('.hd, #pane-helpdesk .ctl-head')) continue;
      if (p.closest('[data-no-i18n], .mono, code, pre, script, style, #toast, [hidden], .hd-ticket, input, textarea')) continue;
      const r = p.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      got.push(t.slice(0, 100));
    }
    return Array.from(new Set(got)).slice(0, 60);
  });
  try {
    // ---- set up in English, wide ----
    const p = await admin('en', 1400);
    await shot(p, 'helpdesk-off-1400-en');
    await tab(p, 'connection');
    await p.fill('#hd-url', jira);
    await p.fill('#hd-user', 'jan@firm.test');
    await p.type('#hd-token', token);
    out.dirty = await p.locator('#save-bar.dirty').count();
    await p.click('.hd-body button:has-text("Try the connection")');
    await p.waitForSelector('.hd-step', {timeout: 20000});
    await p.waitForTimeout(500);
    out.steps = await p.locator('.hd-step.ok').count();
    out.stepsBad = await p.locator('.hd-step.bad').count();
    await shot(p, 'helpdesk-connection-1400-en');
    // the service desk and its request type read from Jira
    await p.click('.hd-pick:has(#hd-sd) button');
    await p.waitForSelector('select#hd-sd', {timeout: 10000});
    await p.selectOption('select#hd-sd', '10');
    await p.waitForSelector('#hd-rt', {timeout: 10000});
    await p.click('.hd-pick:has(#hd-rt) button');
    await p.waitForSelector('select#hd-rt', {timeout: 10000});
    await p.selectOption('select#hd-rt', '26');
    out.rtOptions = await p.locator('select#hd-rt option').count();
    // the trial, saved
    await p.click('#hd-mode .hd-segb[data-v="trial"]');
    await p.waitForTimeout(200);
    await p.click('#set-save');
    await p.waitForTimeout(1200);
    out.savedMode = await p.$eval('#hd-mode .hd-segb.on', (b) => b.dataset.v);
    out.savebarAfter = await p.locator('#save-bar.dirty').count();
    for (const t of ['overview', 'sent', 'routing', 'floods', 'texts', 'log']) {
      await tab(p, t);
      if (t === 'routing') {
        await p.click('.hd-body button:has-text("Add a rule")');
        await p.waitForSelector('.hd-route', {timeout: 5000});
        await p.fill('.hd-route-name', 'Europe certificates');
        await p.click('.hd-route .hd-chip:has-text("Certificate expired")');
      }
      if (t === 'texts') await p.waitForSelector('.hd-ticket-t', {timeout: 15000});
      await shot(p, 'helpdesk-' + t + '-1400-en');
    }
    await tab(p, 'routing');
    await p.click('#set-save');
    await p.waitForTimeout(1200);
    out.rules = await p.locator('.hd-route').count();
    await tab(p, 'sent');
    out.cats = await p.locator('.hd-cat').count();
    out.catsOn = await p.locator('.hd-cat.on').count();
    await p.context().close();
    // ---- Czech and English, wide and 390 px: every tab ----
    for (const [lang, w] of [['cs', 1400], ['cs', 390], ['en', 390]]) {
      const q = await admin(lang, w);
      for (const t of ['overview', 'connection', 'sent', 'routing', 'floods', 'texts', 'log']) {
        await tab(q, t);
        if (t === 'texts') await q.waitForSelector('.hd-ticket-t', {timeout: 15000});
        out.overflow[t + '-' + lang + '-' + w] = await overflow(q);
        if (lang === 'cs') out.english = out.english.concat(await english(q));
        await shot(q, 'helpdesk-' + t + '-' + w + '-' + lang);
      }
      await q.context().close();
    }
    out.english = Array.from(new Set(out.english));
  } catch (e) {
    out.error = String(e && e.stack || e);
  }
  await browser.close();
  console.log(JSON.stringify(out));
})();
