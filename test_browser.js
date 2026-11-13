/* Local browser regression checks. Run after demo_fixture.py and panel.py. */
'use strict';

const assert = require('node:assert/strict');
const {chromium} = require('playwright');

const base = process.env.BASE_URL || 'http://127.0.0.1:8787';
const host = 'pki.talk.svc.example.test';
const errors = [];

async function main() {
    const launch = {headless: true, args: ['--no-sandbox']};
    if (process.env.CHROMIUM_PATH) launch.executablePath = process.env.CHROMIUM_PATH;
    const browser = await chromium.launch(launch);
    const page = await browser.newPage({viewport: {width: 1440, height: 1000}});
    page.on('pageerror', error => errors.push(error.message));
    // Tests never visit or probe any fixture service outside the local panel.
    await page.route('**/*', route => {
        const url = new URL(route.request().url());
        return url.origin === new URL(base).origin ? route.continue() : route.abort();
    });
    const nav = async name => {
        await page.locator('#nav .ni').filter({hasText: name}).click();
        await page.waitForFunction(() => !document.querySelector('#main').textContent.includes('Loading…'));
        assert.equal(await page.getByText('Unable to load this view', {exact: true}).count(), 0);
    };
    const rowCount = async (selector, number) => {
        await page.waitForFunction(({selector, number}) => document.querySelectorAll(selector).length === number, {selector, number});
    };
    const serviceSection = title => page.locator('section.card').filter({has: page.getByRole('heading', {name: title, exact: true})});

    try {
        await page.goto(base);
        await page.getByRole('heading', {name: 'Companies', exact: true}).waitFor();
        await page.locator('tbody tr').filter({hasText: 'Demo'}).click();
        await page.getByRole('heading', {name: 'Demo', exact: true}).waitFor();
        assert.match(await page.locator('#main').textContent(), /Network assets/);
        await page.getByRole('button', {name: '+ Add Network Asset', exact: true}).click();
        await page.locator('#network-asset').fill('203.0.113.0/24');
        await page.getByRole('button', {name: 'Add', exact: true}).click();
        await page.getByRole('heading', {name: 'Demo', exact: true}).waitFor();
        await page.locator('#company-assets-more').scrollIntoViewIfNeeded();
        await page.waitForFunction(() => document.querySelector('#company-assets')?.textContent.includes('203.0.113.0/24'));
        await page.locator('#company-network-recs-more').scrollIntoViewIfNeeded();
        await page.waitForFunction(() => document.querySelector('#company-network-recs')?.textContent.includes('10.0.0.0/8'));
        assert.match(await page.locator('#company-network-recs').textContent(), /Too large/);
        await nav('HTTP Services');
        await page.locator('#host-table').waitFor();
        await rowCount('#host-table tbody tr', 4);
        await page.locator('#fc').selectOption('Demo');
        await rowCount('#host-table tbody tr', 3);
        await page.locator('#fl').selectOption('0');
        await rowCount('#host-table tbody tr', 1);
        assert.match(await page.locator('#host-table').textContent(), /offline\.example\.test/);
        await page.locator('#fl').selectOption('1');
        await rowCount('#host-table tbody tr', 2);
        await page.locator('#fl').selectOption('');
        await page.locator('#host-table a[href^="#service"]').filter({hasText: `http://${host}`}).click();

        await page.getByRole('heading', {name: 'Current Snapshot', exact: true}).waitFor();
        assert.match(await serviceSection('Current Snapshot').textContent(), /54\.184\.41\.43/);
        assert.match(await serviceSection('Current Snapshot').textContent(), /Amazon ELB/);
        assert.match(await page.locator('.response-body').textContent(), /<script>window\.__unsafe=1<\/script>/);
        assert.equal(await page.evaluate(() => window.__unsafe), undefined, 'captured body must remain escaped text');
        assert.equal(await serviceSection('Snapshot History').locator('tbody tr').count(), 3, 'duplicate archive run must be merged');
        assert.equal(await serviceSection('Signals').locator('tbody tr').count(), 1, 'HTTP and HTTPS signals must stay separate');
        await page.screenshot({path: process.env.PREVIEW_PATH || '/tmp/recon-panel-preview.png', fullPage: true});

        await page.locator('#bc a[href^="#subdomain"]').click();
        await page.getByRole('heading', {name: host, exact: true}).waitFor();
        assert.match(await page.locator('#detail-view').textContent(), /subfinder/);
        await page.getByRole('tab', {name: 'DNS History', exact: true}).click();
        await rowCount('#detail-view tbody tr', 3);
        assert.match(await page.locator('#detail-view tbody tr').first().textContent(), /54\.184\.41\.43/);
        await page.getByRole('tab', {name: 'HTTP History', exact: true}).click();
        await rowCount('#detail-view .history-group', 2);
        assert.equal(await page.locator('#detail-view tbody tr').count(), 6);
        await page.getByRole('tab', {name: 'Signals', exact: true}).click();
        await rowCount('#detail-view tbody tr', 2);
        await page.locator('#detail-view button').filter({hasText: /^Details$/}).first().click();
        await page.locator('#dlg[open]').waitFor();
        assert.match(await page.locator('#db').textContent(), /Status/);
        await page.getByRole('button', {name: 'Close', exact: true}).click();

        await page.locator('#bc a[href^="#target"]').click();
        await page.getByRole('link', {name: 'Browse subdomains', exact: true}).click();
        assert.equal(await page.locator('#sub-body').getByText('dns-only.example.test', {exact: true}).count(), 0);
        await page.getByRole('tab', {name: 'Overview', exact: true}).click();
        assert.match(await page.locator('#tview').textContent(), /DNS-only observations\s*3/);

        await nav('Signals');
        await page.locator('#signal-body').waitFor();
        await rowCount('#signal-body tr', 4);
        await page.locator('#gc').selectOption('Demo');
        await rowCount('#signal-body tr', 3);
        await page.locator('#gv').selectOption('INFO');
        await rowCount('#signal-body tr', 1);
        assert.match(await page.locator('#signal-body').textContent(), /INFO/);
        await page.locator('#gt').selectOption('http_change');
        await page.locator('#gtime').selectOption('86400');
        await page.locator('#signal-body button').filter({hasText: /^Resolve$/}).click();
        await page.locator('#signal-body button').filter({hasText: /^Reopen$/}).waitFor();
        await page.locator('#gs').selectOption('resolved');
        assert.equal(await page.locator('#signal-body input[data-signal-index]').count(), 1);
        await page.locator('#gs').selectOption('new');
        assert.equal(await page.locator('#signal-body input[data-signal-index]').count(), 0);
        await page.locator('#gs').selectOption('');
        await page.locator('#gv').selectOption('');
        await page.locator('#gt').selectOption('');
        await page.locator('#gc').selectOption('');
        await rowCount('#signal-body tr', 3);
        await page.locator('#advanced-toggle').click();
        await page.locator('#gq').fill('Historical IP-only');
        await rowCount('#signal-body tr', 1);
        await page.locator('#gq').fill('');
        await page.locator('#gtime').selectOption('');
        await rowCount('#signal-body tr', 4);
        await page.locator('#gs').selectOption('new');
        await page.locator('#select-signals').check();
        await page.locator('#resolve-selected').click();
        await page.waitForFunction(() => document.querySelectorAll('#signal-body input[data-signal-index]').length === 0);
        await page.locator('#gs').selectOption('resolved');
        assert.equal(await page.locator('#signal-body input[data-signal-index]').count(), 4);

        assert.deepEqual(errors, [], 'browser must not report JavaScript errors');
        console.log('Browser checks passed: company assets, lazy recommendations, services, histories, compacted DNS-only counts, routing, escaped response, filters and resolution.');
    } finally {
        await browser.close();
    }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
