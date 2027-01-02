// Works through the interface in a browser for crosscheck_screens.py and
// prints what is on the page as JSON. It compares nothing itself.
//
//   node crosscheck_screens.js PORT TRUTH.json FOLDER
//
// One screen that cannot be reached leaves its key out, with the reason in
// "problems", and the rest go on.

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const [,, port, truthFile, work] = process.argv;
const truth = JSON.parse(fs.readFileSync(truthFile, 'utf8'));

(async () => {
  const browser = await chromium.launch(
    process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  const page = await browser.newPage({ viewport: { width: 1500, height: 950 } });
  const seen = { errors: [], problems: {} };
  page.on('pageerror', e => seen.errors.push(String(e)));
  // While set, a task looks unfinished to the page for this long.
  let hold = 0;
  await page.route('**/api/task?*', async route => {
    if (hold) await new Promise(r => setTimeout(r, hold));
    await route.continue();
  });

  // The next question about a file is answered this late.
  let slowStat = 0;
  await page.route('**/api/stat?*', async route => {
    const ms = slowStat;
    slowStat = 0;
    if (ms) await new Promise(r => setTimeout(r, ms));
    await route.continue();
  });

  await page.goto(`http://127.0.0.1:${port}/`);
  const post = (url, body) => page.evaluate(([u, b]) => fetch('/api/' + u, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(b) }).then(r => r.json()), [url, body]);
  await post('open', { path: truth.disks.A, examiner: 'Tester',
                       case: path.join(work, 'case') });
  await page.reload();
  // strings.js brings in app.js, which a slow computer may still be fetching
  // when the page counts as loaded. Run after it, or it puts its own toast()
  // back over the one below.
  await page.waitForFunction(() => typeof S !== 'undefined' && S.volumes);
  await page.waitForTimeout(1500);

  // Helpers for the page itself.
  await page.evaluate(() => {
    window.__toasts = [];
    const real = window.toast;
    window.toast = (msg, ...rest) => { __toasts.push(String(msg)); return real(msg, ...rest); };
    window.sleep = ms => new Promise(r => setTimeout(r, ms));
    window.text = sel => document.querySelector(sel)?.innerText || '';
    window.till = async (test, ms = 15000) => {
      for (const end = Date.now() + ms; Date.now() < end;) {
        const got = await test();
        if (got) return got;
        await sleep(100);
      }
      return null;
    };
    window.volume = () => S.volumes.partitions.find(p => p.detected);
    window.every = async () => {            // every entry of the volume
      const out = [];
      const go = async (node, at) => {
        const r = await fetchDir(volume().offset, node, at, S.activeId);
        for (const e of r.entries) {
          out.push(e);
          if (e.is_dir && !e.deleted && e.name !== 'lost+found') await go(nodeValue(e), e.path);
        }
      };
      await go(null, '/');
      return out;
    };
    window.file = async at => (await every()).find(e => (e.path || '/' + e.name) === at);
    window.show = async at => {
      const e = await file(at);
      await previewRoot(volume());
      await showEntry(e, volume());
      await sleep(700);
      return e;
    };
    window.on = async label => {
      const ev = S.exhibits.find(x => (x.path || x.label || '').endsWith(label));
      await useExhibit(ev);
      await sleep(500);
    };
    window.bytesAt = async (at, n = 16) => {
      hex.reveal(at);
      await sleep(500);
      const c = hex.cache;
      return [...c.data.slice(at - c.off, at - c.off + n)]
        .map(b => b.toString(16).padStart(2, '0')).join('');
    };
    window.pick = (sel, value) => {
      const el = document.querySelector(sel);
      el.value = value;
      el.dispatchEvent(new Event('change'));
    };
    window.artefact = async mode => {
      document.querySelector('.tab[data-view="triage"]').click();
      document.querySelector(`.dv-mode[data-art="${mode}"]`).click();
      pick('#art-scope', String(volume().offset));
      const done = doArtifacts(true);
      await sleep(100);                     // it was read before: read it again
      document.querySelector('#dlg-rerun-artefact[open]')?.close('ok');
      await done;
      await sleep(300);
      return text('#art-results');
    };
    window.menuOf = async el => {
      el.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, clientX: 300, clientY: 300 }));
      await sleep(150);
      const items = [...document.querySelectorAll('.ctx .ctx-item')];
      return items;
    };
  });

  const see = async (keys, fn, arg) => {
    let timer;
    try {
      const got = await Promise.race([page.evaluate(fn, arg), new Promise((_, no) => {
        timer = setTimeout(() => no(new Error('took too long')), 90000);
      })]);
      if (Array.isArray(keys)) keys.forEach(k => { seen[k] = got[k]; });
      else seen[keys] = got;
    } catch (err) {
      seen.problems[keys] = String(err).slice(0, 400);
    } finally {
      clearTimeout(timer);
      await page.evaluate(() => {
        document.querySelectorAll('dialog[open]').forEach(d => d.close('cancel'));
        closeMenu();
      }).catch(() => null);
    }
  };

  // Before the second exhibit is there.
  await see('diffFirst', async () => {
    document.querySelector('.tab[data-view="diff"]').click();
    await sleep(500);
    return document.querySelector('#diff-a').options.length;
  });
  await post('open', { path: truth.disks.B, add: true });
  await page.evaluate(async () => {
    const st = await api.get('state');
    adoptOpened(st);
    await sleep(800);
  });

  // A volume of one exhibit is on show when the other is chosen. Its start is
  // moved, as the two disks here are laid out alike and real ones are not.
  await see('scanBoxes', async () => {
    const boxes = () => ['carve', 'find', 'hash', 'time'].map(k => {
      const box = document.querySelector(`#${k}-scope`);
      return box.selectedIndex < 0 ? '(blank)' : box.selectedOptions[0].text;
    });
    await on('diskA.img');
    await previewRoot(volume());
    S.scope = { ...S.scope, part: volume().offset + 512, ev: S.activeId };
    await on('diskB.img');
    const other = boxes();
    S.scope = { ...S.scope, part: volume().offset, ev: S.activeId };
    scopeOptions();
    return { other, same: boxes() };
  });

  // A file of disk A is on show. Disk B is then opened by its arrow in the
  // tree, or was chosen just before and answers late. Whatever is done with
  // the file of A is to be done with that file.
  await see('mixed', async () => {
    const ex = side => S.exhibits.find(x => x.path.endsWith(`disk${side}.img`));
    const vol = side => ex(side).volumes.partitions.find(p => p.detected);
    const letter = async side => (await fetchDir(vol(side).offset, null, '/',
      ex(side).evidence_id)).entries.find(e => e.name === 'letter.txt');
    const sideOf = id => (S.exhibits.find(x => x.evidence_id === +id)
      ?.path || '').slice(-5, -4);
    const use = async () => {
      const out = { named: S.scope.empty ? '' : sideOf(S.scope.ev), sent: {} };
      if (!S.scope.empty) {
        const b = await rangeBytes(0, S.scope.size > 64 ? 64 : S.scope.size);
        out.bytes = (new TextDecoder().decode(b).match(/disk ([AB])/) || [])[1];
      }
      const e = await letter('A');
      const post = api.post;
      api.post = async (to, body, id = S.activeId) => {
        const r = await post.call(api, to, body, id);
        out.sent[to] = sideOf(id);
        if (to === 'export/file') out.exported = r.path;
        return r;
      };
      try {
        await exportEntry(e, vol('A'));
        await hashScope(vol('A'), 'file', e);
        await tagDialog(e, vol('A'));
        document.querySelector('#tag-custom').value = 'mixed';
        document.querySelector('#dlg-tag').close('ok');
        await till(() => out.sent.tag, 5000);
      } finally { api.post = post; }
      return out;
    };

    const got = {};
    await selectPartition(ex('A'), vol('A'));
    await showEntry(await letter('A'), vol('A'));
    await sleep(700);
    const root = document.querySelector(
      `.exhibit-root[data-ev="${ex('B').evidence_id}"]`);
    if (!root.isOpen) await root.toggle(true);
    const row = [...root.nextElementSibling.children].find(
      x => x.dataset && x.dataset.part === String(vol('B').offset));
    await row.toggle(row.isOpen ? false : true);
    if (!row.isOpen) await row.toggle(true);
    await sleep(700);
    got.opened = await use();

    await showEntry(await letter('B'), vol('B'));
    await sleep(700);
    document.querySelector('.tab[data-view="triage"]').click();
    await useExhibit(ex('A'));
    const real = window.fetch;
    window.fetch = async (url, ...rest) => {
      const r = await real(url, ...rest);
      if (String(url).includes('evidence/select')) await sleep(1200);
      return r;
    };
    try {
      document.querySelector('.tab[data-view="sources"]').click();
      await sleep(200);
      await selectPartition(ex('A'), vol('A'));
      await showEntry(await letter('A'), vol('A'));
      await sleep(3000);
    } finally { window.fetch = real; }
    got.late = await use();
    return got;
  });

  // What each tab lists of one exhibit, once another is chosen.
  await see('apart', async () => {
    const ex = side => S.exhibits.find(x => x.path.endsWith(`disk${side}.img`));
    const use = async side => { await useExhibit(ex(side)); await sleep(900); };
    const lists = async side => Object.keys((await api.get(
      'artefacts', {}, ex(side).evidence_id)).items || {})
      .map(k => k.split(':')[0]).sort();
    const open = view => document.querySelector(`.tab[data-view="${view}"]`).click();
    const got = {};
    await use('A');
    await artefact('wallets');
    got.link = document.querySelector('#list-export').href;
    got.own = text('#art-results').includes('seed.txt');
    await api.post('attack/tag', { part: 0, target_kind: 'file',
      target_ref: 'x', target_label: 'of disk A', technique: 'T1005',
      technique_name: 'Data from Local System', tactic: 'TA0009' });
    await use('B');
    open('triage');
    await sleep(900);
    got.list = text('#art-results') + text('#art-tree') + text('#art-bar');
    open('tags');
    got.tags = text('#tag-results');
    open('attack');
    await sleep(400);
    got.attack = text('#attack-results');
    await show('/letter.txt');
    got.chips = text('#tag-strip');
    await use('A');
    await show('/letter.txt');
    got.ownChips = text('#tag-strip');

    // An answer about A that comes when B has been chosen.
    const real = window.fetch;
    window.fetch = async (url, ...rest) => {
      const r = await real(url, ...rest);
      if (String(url).includes('/api/recyclebin')) await sleep(1500);
      return r;
    };
    try {
      open('triage');
      document.querySelector('.dv-mode[data-art="recyclebin"]').click();
      document.querySelector('#btn-artifacts').click();
      await sleep(100);
      await use('B');
      await sleep(1500);
    } finally { window.fetch = real; }
    got.late = text('#art-tree');
    got.lateFiled = [await lists('A'), await lists('B')];

    // Many lists of A, with B chosen while they are read.
    await use('A');
    await openPicker();
    const run = ['appcompat', 'browser', 'bam', 'srum', 'tasks', 'shellbags',
                 'winsearch', 'access'];
    document.querySelector('#dlg-picker').close('cancel');
    const running = runSelection(run);
    await use('B');
    await running;
    got.ran = [run.length, await lists('A'), await lists('B')];
    return got;
  });

  for (const side of ['A', 'B']) {
    await page.evaluate(s => on(`disk${s}.img`), side);
    await see('list' + side, async () => {
      await previewRoot(volume());
      await till(() => dirView.entries.length > 5);
      await sleep(300);
      const heads = [...document.querySelectorAll('#dirlist thead th')]
        .map(x => x.innerText.trim().toLowerCase());
      const at = heads.findIndex(x => x.startsWith('modified'));
      return [...document.querySelectorAll('#dirlist tbody tr:not(.is-apart)')].map(tr => ({
        name: [...tr.querySelector('.nm').childNodes].filter(n => n.nodeType === 3)
          .map(n => n.data).join(''),
        modified: tr.children[at].innerText }));
    });
    await see('letter' + side, async () => {
      await show('/letter.txt');
      return text('#preview-body');
    });
    await see('start' + side, async () => {
      const out = {};
      for (const at of ['/letter.txt', '/long.txt', '/photo.jpg', '/data.sqlite',
                        '/log.evtx', '/twice.zip', '/mail/inbox', '/noise.bin']) {
        await show(at);
        out[at] = await bytesAt(0);
      }
      return out;
    });
    await see('exported' + side, async () => {
      const out = {};
      for (const e of await every()) {
        if (e.is_dir || e.deleted) continue;
        const r = await api.post('export/file', {
          part: volume().offset, entry: e, node: nodeValue(e), name: e.name,
          path: e.path, size: e.size, dest: null });
        if (r.path) out[e.path] = r.path;
      }
      return out;
    });
    await see('hashes' + side, async () => {
      document.querySelector('#f-name').value = 'letter';
      pick('#hash-scope', String(volume().offset));
      await doHash();
      document.querySelector('#f-name').value = '';
      return Object.fromEntries(S.hashRows.filter(h => !h.deleted)
        .map(h => [h.path, h.md5]));
    });
  }
  await page.evaluate(() => on('diskA.img'));

  await see('long', async () => { await show('/long.txt'); return text('#preview-body'); });
  await see('noise', async () => { await show('/noise.bin'); return text('#preview-body'); });
  await see('wide', async () => {
    let all = '';
    for (const name of ['/utf16.ini', '/utf16.log', '/mixed.bin']) {
      await show(name);
      all += text('#preview-body') + '\n';
    }
    return all;
  });
  await see('wallets', () => artefact('wallets'));
  await see(['sqlite', 'sqliteRow1', 'sqliteRow2', 'sqliteNote'], async () => {
    const e = await show('/data.sqlite');
    await openSqlite(e, volume(), 'facts');
    const rows = [...document.querySelectorAll('#preview-body .reg-body tbody tr')]
      .slice(0, 2).map(tr => [...tr.children].map(td => td.innerText));
    const body = document.querySelector('#preview-body .reg-body');
    return { sqlite: rows.flat().join('|'), sqliteRow1: rows[0], sqliteRow2: rows[1],
             sqliteNote: [...body.children].filter(x => x.tagName !== 'TABLE')
               .map(x => x.innerText).join('\n') };
  });
  await see('zip', async () => {
    const out = [];
    for (const n of [0, 1]) {
      await show('/twice.zip');
      await till(() => document.querySelectorAll('.zrow').length === 2, 4000);
      document.querySelectorAll('.zrow')[n].click();
      await sleep(600);
      out.push(text('#preview-body'));
    }
    return out;
  });
  await see('evtx', async () => {
    await show('/log.evtx');
    await till(() => document.querySelector('table.evtx'), 4000);
    return text('#preview-body');
  });
  await see('photo', async () => {
    await show('/photo.jpg');
    return document.querySelector('#inspect').innerText;
  });
  await see('gone', async () => {
    const e = (await every()).find(x => x.name === 'gone.txt');
    await showEntry(e, volume());
    await sleep(600);
    return document.querySelector('#inspect').innerText;
  });
  await see('runBytes', async () => {
    await show('/long.txt');
    document.querySelector('#inspect .runbar[data-off]').click();
    await sleep(600);
    return bytesAt(S.cursor);
  });
  await see('copied', async () => {
    await show('/letter.txt');
    const b = await rangeBytes(0, 16);
    return [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  });

  await see(['mail', 'mailLong'], async () => {
    const mail = await artefact('mail');
    const row = [...document.querySelectorAll('#art-results .result')]
      .find(x => x.innerText.includes('hello A 1'));
    row.click();
    await sleep(300);
    return { mail, mailLong: text('#art-results .mail-detail') };
  });
  await see('browser', () => artefact('browser'));
  await see('safariDownloads', async () => {
    document.querySelector('[data-product="Safari"][data-kind="Downloads"]').click();
    await sleep(300);
    return text('#art-results');
  });
  await see('messages', () => artefact('messages'));
  await see('appusage', () => artefact('appusage'));
  await see('autostart', () => artefact('autostart'));
  await see('prefetch', () => artefact('prefetch'));

  // The same lists in the report, the timeline and a file.
  await page.evaluate(() => on('diskA.img'));
  seen.lists = {};
  for (const kind of ['mail', 'prefetch', 'evtx', 'messages', 'appusage',
                      'autostart']) {
    try {
      // A list read before is shown again, one that was not is read.
      await page.evaluate(async mode => {
        document.querySelector('.tab[data-view="triage"]').click();
        document.querySelector(`.dv-mode[data-art="${mode}"]`).click();
        pick('#art-scope', String(volume().offset));
        await doArtifacts(false);
      }, kind);
      const saved = path.join(work, `${kind}.zip`);
      const [file] = await Promise.all([
        page.waitForEvent('download', { timeout: 20000 }),
        page.click('#list-export')]);
      await file.saveAs(saved);
      await page.click('#list-open');
      await page.waitForSelector('.list-rows tbody tr', { timeout: 20000 });
      const got = { saved, table: await page.innerText('.list-rows') };
      await page.click('.list-rows tbody tr:not(.is-apart) input');
      await page.waitForFunction(() => / 1$/.test(
        document.querySelector('#list-chosen').textContent), null,
                                 { timeout: 10000 });
      await page.click('#list-chosen');
      await page.waitForSelector('#list-none', { timeout: 10000 });
      got.chosen = await page.innerText('.list-rows');
      await page.click('#list-open');
      seen.lists[kind] = got;
    } catch (err) {
      seen.problems['lists ' + kind] = String(err).slice(0, 400);
    }
  }
  await see('listTimeline', async () => {
    document.querySelector('.tab[data-view="time"]').click();
    pick('#time-scope', String(volume().offset));
    await doTimeline();
    const out = { summary: text('#time-summary') };
    for (const only of ['prefetch', 'mail', 'evtx', 'files']) {
      pick('#time-only', only);
      await sleep(1500);
      out[only] = text('#time-results');
    }
    pick('#time-only', 'prefetch');
    await sleep(1500);
    document.querySelector('#time-results .result').click();
    await sleep(1000);
    out.inspect = text('#inspect');
    pick('#time-only', '');
    return out;
  });

  // Asked for on one exhibit, finished with another on screen.
  const late = async (key, run, look) => {
    await page.evaluate(() => on('diskA.img'));
    await page.evaluate(() => { __toasts.length = 0; });
    hold = 1500;
    const going = page.evaluate(run).catch(() => null);
    await page.waitForTimeout(500);
    await see(key + 'Switched', () =>
      useExhibit(S.exhibits.find(x => x.path.endsWith('diskB.img'))));
    await Promise.race([going, page.waitForTimeout(20000)]);
    hold = 0;
    await page.waitForTimeout(400);
    await see(key, look);
  };
  await late('lateTimeline', async () => {
    pick('#time-scope', String(volume().offset));
    return doTimeline();
  }, () => document.querySelectorAll('#time-results .result').length > 0
    && S.timeline?.ev !== S.activeId);
  await late('lateCarve', async () => {
    document.querySelector('#carve-unalloc').checked = false;
    pick('#carve-scope', '');
    return doCarve();
  }, () => document.querySelectorAll('#carve-results .result').length > 0);
  await late('lateSearch', async () => {
    document.querySelector('#find-terms').value = 'letter';
    pick('#find-mode', 'media');
    pick('#find-scope', '');
    return doFind();
  }, () => document.querySelectorAll('#find-results .result').length > 0);
  await late('lateMail', async () => artefact('mail'),
             () => document.querySelector('#art-results').innerText.includes('hello A'));

  await page.evaluate(() => on('diskA.img'));
  await see('carveLeft', async () => {
    document.querySelector('#carve-unalloc').checked = false;
    pick('#carve-scope', '');
    await doCarve();
    if (!document.querySelectorAll('#carve-results .result').length) return 'nothing was carved';
    await on('diskB.img');
    return document.querySelectorAll('#carve-results .result').length;
  });
  await page.evaluate(() => on('diskA.img'));
  await see('triageB', async () => {
    const all = document.querySelector('#ft-all');
    if (all) all.checked = true;
    await runFileTypes();
    await loadTriage();
    const items = [...document.querySelectorAll('#triage-results .tri-item[data-path]')]
      .filter(x => x.dataset.path === '/notes/renamed.txt');
    // The two files differ, so one of the rows is of disk B.
    const r = await api.get('triage');
    const rows = r.findings.find(f => f.kind === 'filetype').items
      .filter(x => x.path === '/notes/renamed.txt');
    const b = S.exhibits.find(x => x.path.endsWith('diskB.img')).evidence_id;
    items[rows.findIndex(x => x.evidence_id === b)].click();
    await till(() => S.scope.file && S.scope.entry?.name === 'renamed.txt');
    const bytes = await rangeBytes(0, S.scope.size);
    return textOf(bytes);
  });
  await page.evaluate(() => on('diskA.img'));
  await see(['hitExport', 'savedHit'], async () => {
    document.querySelector('#find-terms').value = 'letter is on disk';
    pick('#find-mode', 'content');
    if (document.querySelector('#find-mode').value !== 'content') {
      const o = [...document.querySelector('#find-mode').options]
        .find(x => !/media|indexed|name/.test(x.value));
      pick('#find-mode', o.value);
    }
    pick('#find-scope', '');
    await doFind();
    const row = [...document.querySelectorAll('#find-results .result')]
      .find(x => x.innerText.includes('letter.txt'));
    const items = await menuOf(row);
    let at = null;
    const real = api.post;
    api.post = async (p, ...rest) => {
      const r = await real.call(api, p, ...rest);
      if (p === 'export/file') at = r.path;
      return r;
    };
    items.find(x => /^export/i.test(x.innerText))?.click();
    await till(() => at, 5000);
    api.post = real;
    const asked = window.prompt;
    window.prompt = () => 'kept';
    await saveCurrentSearch();
    window.prompt = asked;
    await on('diskB.img');
    await openSavedSearch(S.savedSearches[0].id);
    [...document.querySelectorAll('#find-results .result')]
      .find(x => x.innerText.includes('letter.txt')).click();
    await sleep(1500);
    return { hitExport: at, savedHit: text('#preview-body') };
  });

  await page.evaluate(() => on('diskA.img'));
  await see(['marks', 'markMenu'], async () => {
    const e = await show('/letter.txt');
    await api.post('bookmark', {
      offset: 4, length: 6, label: 'in a file', source: 'hex', in_report: true,
      note: '', category: '', colour: '', frame: 'file', part: volume().offset,
      node: String(nodeValue(e)), mark_in: '/letter.txt' });
    await loadMarks();
    document.querySelector('.tab[data-view="marks"]').click();
    renderMarks();
    const row = document.querySelector('#mark-results .result');
    const items = await menuOf(row);
    return { marks: text('#mark-results'),
             markMenu: items.map(x => x.innerText).join('\n') };
  });
  await see('ranges', async () => {
    const out = [];
    for (const length of [100, 200]) {
      const r = await api.post('export', { offset: 0, length, ext: 'bin' });
      out.push(r.path);
    }
    return out;
  });
  await see('shortToast', async () => {
    __toasts.length = 0;
    await exportRange({ offset: S.image.size - 100, length: 5000, part: null });
    return __toasts.join('\n');
  });

  // Everything again in New Zealand's time.
  await see('zone', async () => {
    const tz = { name: 'New Zealand', offset_minutes: 720,
                 daylight_offset_minutes: 780, source: 'the examiner',
                 dst_transitions: {
                   bias: -720, standard_bias: 0, daylight_bias: -60,
                   daylight: { month: 9, week: 5, dow: 0, hour: 2, minute: 0 },
                   standard: { month: 4, week: 1, dow: 0, hour: 3, minute: 0 } } };
    await previewRoot(volume());
    await till(() => dirView.entries.length > 5);
    S.lastEntry = null;
    inspecting.entry = null;
    await api.post('timezone/apply', { timezone: tz });
    S.tz = { ...tz, label: tzLabel(tz.offset_minutes) };
    redrawDates();
    await sleep(500);
    return true;
  });
  await see('zoneList', () => text('#dirlist'));
  await see('zoneTimeline', async () => {
    pick('#time-scope', String(volume().offset));
    await doTimeline();
    return text('#time-results').slice(0, 4000);
  });
  await see('zoneEvtx', async () => {
    await show('/log.evtx');
    await till(() => document.querySelector('table.evtx'), 4000);
    return text('#preview-body');
  });
  await page.evaluate(() => { S.tz = null; });

  await see('diffChoices', async () => {
    document.querySelector('.tab[data-view="diff"]').click();
    renderDiffPanel();
    await sleep(500);
    return document.querySelector('#diff-a').options.length;
  });
  await see(['diff', 'diffChanged'], async () => {
    if (document.querySelector('#diff-a').options.length < 2) {
      diffPartsLoaded = false;
      renderDiffPanel();
      await sleep(500);
    }
    await runDiff();
    await till(() => document.querySelector('#diff-results table'));
    const table = [...document.querySelectorAll('#diff-results table')]
      .find(t => t.querySelector('tr.ch'));
    if (!table) throw Error('no table: ' + text('#diff-results').slice(0, 300)
      + [...document.querySelectorAll('.toast')].map(x => x.innerText));
    return { diff: text('#diff-results'),
             diffChanged: [...table.querySelectorAll('tr.ch')]
               .map(tr => tr.children[0].innerText) };
  });

  await see('oldLogs', () => artefact('evtx'));
  slowStat = 1200;
  await see(['quickInspect', 'quickBytes'], async () => {
    await on('diskA.img');
    const [one, two] = [await file('/long.txt'), await file('/letter.txt')];
    showEntry(one, volume());
    await sleep(200);
    await showEntry(two, volume());
    await sleep(2500);
    return { quickInspect: text('#inspect'),
             quickBytes: document.querySelector('#hex-scope').textContent };
  });

  // Techniques and tags are of the exhibit they were given on.
  await page.evaluate(() => on('diskB.img'));
  await see('tagged', async () => {
    const e = await file('/letter.txt');
    await tagDialog(e, volume());
    document.querySelector('#tag-custom').value = 'Relevant';
    const sel = document.querySelector('#tag-attack');
    sel.value = [...sel.options].find(o => o.value).value;
    document.querySelector('#dlg-tag').close('ok');
    await sleep(800);
    await on('diskA.img');
    const f = await file('/letter.txt');
    await tagDialog(f, volume());
    document.querySelector('#tag-custom').value = 'Relevant';
    document.querySelector('#dlg-tag').close('ok');
    await sleep(800);
    return S.tags.length;
  });
  await see(['rawPanel', 'rawVerify'], async () => {
    showPartition(S.image);
    const rawPanel = document.querySelector('#inspect').innerText;
    await runVerify();
    await sleep(300);
    return { rawPanel, rawVerify: document.querySelector('#inspect').innerText };
  });
  await post('open', { path: truth.disks.wrong, add: true });
  await see('wrongRow', async () => {
    adoptOpened(await api.get('state'));
    await sleep(800);
    await on('wrong.E01');
    await runVerify();
    document.querySelector('.tab[data-view="cases"]')?.click();
    await renderCases();
    return [...document.querySelectorAll('#cases-results .result[data-ev]')]
      .find(x => x.innerText.includes('wrong.E01')).innerText;
  });
  await see('auditExports', async () => {
    const r = await api.get('audit');
    return r.entries.filter(x => x.action === 'export.range' || x.action === 'export.file')
      .map(x => x.detail);
  });
  await see('audit', async () => {
    for (let i = 0; i < 520; i++) {
      await api.post('bookmark', { offset: i, length: 1, label: 'n' + i, note: '',
        source: 'hex', category: '', colour: '', in_report: false, frame: 'media' });
    }
    document.querySelector('#btn-audit').click();
    await till(() => document.querySelector('#dlg-audit').open, 5000);
    return text('#audit-body').slice(0, 3000);
  });
  await see('report', async () => (await api.post('report/write', {})).path);
  seen.manifest = path.join(work, 'case', 'exports', 'manifest.csv');
  seen.pwned = await page.evaluate(() => !!window.PWNED);
  seen.images_x = await page.evaluate(() =>
    document.querySelectorAll('img[src="x"]').length);
  await page.screenshot({ path: path.join(work, 'last.png') });
  process.stdout.write(JSON.stringify(seen));
  if (Object.keys(seen.problems).length) {
    process.stderr.write(JSON.stringify(seen.problems, null, 1) + '\n');
  }
  await browser.close();
})().catch(err => { console.error(err); process.exit(1); });
