/* History and detail views. This script is embedded in panel.py at release. */
const DETAIL = {route: {}, generation: 0, signalRows: [], selected: new Set()};
const severityClass = {CRITICAL: 'r', HIGH: 'o', MEDIUM: 'y', LOW: 'b', INFO: ''};
const severityList = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const queryString = values => new URLSearchParams(Object.entries(values).filter(([, v]) => v !== undefined && v !== null)).toString();
const viewURL = (view, values = {}) => '#' + view + (Object.keys(values).length ? '?' + queryString(values) : '');
const liveBadge = (live, label = '') => `<span class="pill ${live === true ? 'g' : ''}">${esc(label)}${label ? ' ' : ''}${live === true ? 'Live' : live === false ? 'Offline' : 'Unknown'}</span>`;
const severityBadge = sev => `<span class="pill ${severityClass[sev] || ''}">${esc(sev || 'INFO')}</span>`;
const statusBadge = status => `<span class="pill ${scls(Number(status))}">${Number(status) || '—'}</span>`;
const safeExternal = raw => {
    try { const value = new URL(raw); return ['http:', 'https:'].includes(value.protocol) ? value.href : ''; }
    catch (_) { return ''; }
};
const externalLink = raw => safeExternal(raw) ? `<a class="external" href="${esc(safeExternal(raw))}" target="_blank" rel="noopener noreferrer" aria-label="Open external URL" title="Open external URL">↗</a>` : '';
const hostLink = (host, company = CO, domain = SC) => `<a class="mono" href="${esc(viewURL('subdomain', {c: company, d: domain, h: host}))}">${esc(host)}</a>`;
const serviceLink = h => `<a class="mono" href="${esc(viewURL('service', {c: h.company || CO, d: h.domain || SC, u: h.url}))}">${esc(h.url)}</a>`;
const emptyRow = (cols, message) => `<tr><td colspan="${cols}" class="empty">${esc(message)}</td></tr>`;
const historyNote = note => note ? `<p class="history-note">${esc(note)}</p>` : '';
const snapshotTime = item => Number(item.scanned_at || item.ts || item.last_seen || 0);
const newestFirst = items => [...(items || [])].sort((a, b) => snapshotTime(b) - snapshotTime(a));
const PAGE_SIZE = 100;
const LAZY = {observer: null, loading: false, page: null, load: null};
const COMPANY_UI = {domains: [], assets: [], domainRecs: [], networkRecs: [], pages: {}, loading: new Set()};

function watchMore(load) {
    LAZY.observer?.disconnect();
    LAZY.load = load;
    const sentinel = $('#load-more');
    if (!sentinel) return;
    LAZY.observer = new IntersectionObserver(entries => {
        if (entries.some(entry => entry.isIntersecting) && !LAZY.loading && LAZY.page?.has_more) load(false);
    }, {rootMargin: '500px 0px'});
    LAZY.observer.observe(sentinel);
}

function routeTo(view, values = {}) {
    const next = viewURL(view, values);
    if (location.hash === next) renderRoute();
    else location.hash = next;
}

go = function (view, company, domain) {
    const values = {};
    if (company !== undefined) CO = company;
    if (domain !== undefined) SC = domain;
    if (['co', 'addt', 'addasset', 'bulkimport', 'hackerone', 'target', 'service', 'subdomain'].includes(view)) values.c = CO;
    if (view === 'target') { values.d = SC; values.tab = 'overview'; }
    routeTo(view, values);
};

async function renderRoute() {
    const [viewName, rawQuery = ''] = location.hash.slice(1).split('?');
    const view = viewName || 'companies';
    const params = Object.fromEntries(new URLSearchParams(rawQuery));
    if (params.c !== undefined) CO = params.c;
    if (params.d !== undefined) SC = params.d;
    DETAIL.route = {view, ...params};
    DETAIL.generation++;
    LAZY.observer?.disconnect();
    LAZY.page = null;
    const generation = DETAIL.generation;
    clearInterval(POLL);
    POLL = null;
    CUR = view;
    TAB = params.tab || (view === 'scan' ? 'engine' : 'overview');
    nav(['co', 'addco', 'addt', 'addasset', 'bulkimport', 'hackerone', 'target', 'subdomain'].includes(view) ? 'companies' : view === 'service' ? 'hosts' : view === 'addex' ? 'scope' : view);
    const pages = {companies: rCompanies, addco: rAddCo, co: rCo, addt: rAddT, addasset: rAddAsset, bulkimport: rBulkImport, hackerone: rHackerOneImport, target: rTarget, scope: rScope, addex: rAddEx, hosts: rHosts, scan: rScan, signals: rSignals, notif: rNotif, subdomain: rSubdomain, service: rService};
    $('#main').innerHTML = '<div class="card mut">Loading…</div>';
    try { await (pages[view] || rCompanies)(); }
    catch (error) { if (generation !== DETAIL.generation) return; $('#main').innerHTML = `<div class="card"><h3>Unable to load this view</h3><p class="mut">${esc(error.message)}</p><button class="btn" onclick="renderRoute()">Try again</button></div>`; }
}

function detailBreadcrumb(host, service = '') {
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co', {c: CO}))}">${esc(CO)}</a> / <a href="${esc(viewURL('target', {c: CO, d: SC}))}">${esc(SC)}</a> / ${service ? hostLink(host) + ' / <b>' + esc(service) + '</b>' : '<b>' + esc(host) + '</b>'}`);
}

function tabLinks(view, values, tabs, active) {
    return `<div class="tabs" role="tablist">${tabs.map(([key, title]) => `<a class="tab ${key === active ? 'on' : ''}" role="tab" aria-selected="${key === active}" href="${esc(viewURL(view, {...values, tab: key}))}">${esc(title)}</a>`).join('')}</div>`;
}

function companyStatusBadges(statuses = {}) {
    return `<div class="status-badges">${[['2xx','g'],['3xx','b'],['4xx','y'],['5xx','r']].map(([key, cls]) => `<span class="pill ${cls}">${key}: ${num(statuses[key])}</span>`).join('')}</div>`;
}

function companyDomainTable(items) {
    return `<div class="tw"><table><thead><tr><th>Domain</th><th>Wordlists</th><th>Subdomains</th><th>HTTP Services</th><th>Last activity</th><th>Actions</th></tr></thead><tbody>${items.map(item => `<tr><td><a class="mono" href="${esc(viewURL('target',{c:CO,d:item.domain,tab:'overview'}))}">${esc(item.scope)}</a></td><td>${(item.wordlists||[]).map(x=>`<span class="chip">${esc(x)}</span>`).join('')||'<span class="mut">passive</span>'}</td><td>${num(item.subdomains)}</td><td>${companyStatusBadges(item.statuses)}</td><td class="mono mut">${fmt(item.last_activity)}</td><td><a class="btn sm" href="${esc(viewURL('target',{c:CO,d:item.domain,tab:'overview'}))}">View</a> <button class="btn sm" onclick='editTarget(${JSON.stringify(item.domain)},${JSON.stringify(item.scope)},${JSON.stringify(item.wordlists||[])})'>Edit</button> ${item.running ? `<button class="btn sm bad" onclick="ctl('stop','${esc(item.scope)}')">Stop</button>` : `<button class="btn sm" onclick="ctl('start','${esc(item.scope)}')">Resume</button> <button class="btn sm" onclick="ctl('reset','${esc(item.scope)}')">Reset</button>`}</td></tr>`).join('') || emptyRow(6, 'No domains yet.')}</tbody></table></div>`;
}

function companyAssetTable(items) {
    return `<div class="tw"><table><thead><tr><th>Type</th><th>Network Asset</th><th>Size</th><th>Status</th><th>Source</th><th>Actions</th></tr></thead><tbody>${items.map(item => `<tr><td><span class="pill ${item.type === 'ASN' ? 'b' : ''}">${esc(item.type)}</span></td><td class="mono">${esc(item.value)}</td><td>${item.ip_count === null || item.ip_count === undefined ? 'Unknown' : num(item.ip_count)}</td><td>${item.too_large ? '<span class="pill asset-warning">Too large · review only</span>' : '<span class="pill g">Active</span>'}</td><td>${esc(item.source || 'manual')}</td><td><button class="btn sm bad" onclick="removeNetworkAsset('${esc(item.id)}')">Delete</button></td></tr>`).join('') || emptyRow(6, 'No network assets added.')}</tbody></table></div>`;
}

function companyRecommendationTable(items, kind) {
    const network = kind === 'network';
    return `<div class="tw"><table><thead><tr><th>Type</th><th>${network ? 'Range / ASN' : 'Suggestion'}</th><th>Matches</th><th>Last seen</th><th>Actions</th></tr></thead><tbody>${items.map(item => `<tr><td><span class="pill ${network ? 'b' : ''}">${esc(item.type)}</span>${item.too_large ? ' <span class="pill asset-warning">Too large</span>' : ''}</td><td class="mono">${esc(item.value)}</td><td>${num(item.matches)}</td><td class="mono mut">${fmt(item.last_seen)}</td><td><button class="btn sm grn" onclick="handleRecommendation('${kind}','${esc(item.id)}','accept')">Accept</button> <button class="btn sm" onclick="handleRecommendation('${kind}','${esc(item.id)}','dismiss')">Dismiss</button></td></tr>`).join('') || emptyRow(5, 'No recommendations.')}</tbody></table></div>`;
}

function recommendationBatchButtons(kind) {
    return `<button class="btn sm grn" onclick="handleLoadedRecommendations('${kind}','accept')">Accept all loaded</button><button class="btn sm" onclick="handleLoadedRecommendations('${kind}','dismiss')">Dismiss all loaded</button>`;
}

rCo = async function () {
    const generation = DETAIL.generation;
    const data = await api('/api/company?' + queryString({c: CO, tab: 'overview', offset: 0, limit: 50}));
    if (generation !== DETAIL.generation) return;
    const overview = data.overview || {};
    COMPANY_UI.domains = data.items || [];
    COMPANY_UI.assets = [];
    COMPANY_UI.domainRecs = [];
    COMPANY_UI.networkRecs = [];
    COMPANY_UI.pages = {domains: data.page || {has_more:false}};
    COMPANY_UI.loading.clear();
    bc(`<a href="#companies">Companies</a> / <b>${esc(CO)}</b>`);
    $('#main').innerHTML = `<div class="row page-heading"><h2>${esc(CO)}</h2><span class="sp"></span><div class="row company-actions"><button class="btn" onclick="go('addt')">+ Add Domain</button><button class="btn" onclick="go('addasset')">+ Add Network Asset</button><button class="btn" onclick="go('bulkimport')">Bulk Upload</button><button class="btn" onclick="go('hackerone')">HackerOne Import</button><button class="btn bad" onclick="delCo()">Delete Company</button></div></div><div class="grid metric-strip">${[['Domains',overview.domains],['HTTP subdomains',overview.subdomains],['HTTP services',overview.services],['IPs',overview.ips],['Network assets',overview.network_assets],['DNS-only observations',overview.dns_only],['Last activity',fmt(overview.last_activity)]].map(([label,value]) => `<div class="card metric"><span class="mut">${label}</span><strong>${typeof value === 'number' ? num(value) : esc(value)}</strong></div>`).join('')}</div><section class="card company-section"><div class="row"><h3>Domains</h3><span class="sp"></span><span class="mut small" id="company-domain-count"></span></div><div class="company-list-scroll" id="company-domains">${companyDomainTable(COMPANY_UI.domains)}</div><div class="section-sentinel" id="company-domains-more">${data.page?.has_more ? `<button class="btn" onclick="loadCompanySection('domains')">Load more</button>` : 'All domains loaded'}</div></section><section class="card company-section"><div class="row"><h3>Network Assets</h3><span class="sp"></span><span class="mut small">Stored as prefixes; never expanded in the panel</span></div><div class="company-list-scroll" id="company-assets"><div class="empty">Not loaded yet.</div></div><div class="section-sentinel" id="company-assets-more"><button class="btn" onclick="loadCompanySection('assets',true)">Load network assets</button></div></section><section class="card company-section"><div class="row"><h3>Wildcard / Domain Recommendations</h3><span class="sp"></span>${recommendationBatchButtons('domain')}</div><p class="resource-note">Accept creates stopped wildcard scopes (for example, target.com becomes *.target.com). Dismiss removes loaded rows and retains only compact IDs so they do not return.</p><div class="company-list-scroll" id="company-domain-recs"><div class="empty">Not loaded yet.</div></div><div class="section-sentinel" id="company-domain-recs-more"><button class="btn" onclick="loadCompanySection('recommendations',true,'domain')">Load recommendations</button></div></section><section class="card company-section"><div class="row"><h3>Network Origin Recommendations</h3><span class="sp"></span>${recommendationBatchButtons('network')}</div><p class="resource-note">Accept only records loaded prefixes. Large CIDRs and ASNs remain review-only. Dismiss stores only compact IDs.</p><div class="company-list-scroll" id="company-network-recs"><div class="empty">Not loaded yet.</div></div><div class="section-sentinel" id="company-network-recs-more"><button class="btn" onclick="loadCompanySection('recommendations',true,'network')">Load recommendations</button></div></section>`;
    renderCompanyDomainCount();
};

function renderCompanyDomainCount() {
    if ($('#company-domain-count')) $('#company-domain-count').textContent = `${num(COMPANY_UI.domains.length)} of ${num(COMPANY_UI.pages.domains?.total)} loaded`;
}

async function loadCompanySection(tab, initial = false, kind = '') {
    const key = tab === 'recommendations' ? kind + 'Recs' : tab;
    if (COMPANY_UI.loading.has(key)) return;
    const pageKey = tab === 'recommendations' ? kind : tab;
    if (!initial && COMPANY_UI.pages[pageKey] && !COMPANY_UI.pages[pageKey].has_more) return;
    COMPANY_UI.loading.add(key);
    try {
        const current = tab === 'domains' ? COMPANY_UI.domains : tab === 'assets' ? COMPANY_UI.assets : kind === 'network' ? COMPANY_UI.networkRecs : COMPANY_UI.domainRecs;
        const data = await api('/api/company?' + queryString({c: CO, tab, kind, offset: initial ? 0 : current.length, limit: 50}));
        const next = initial ? (data.items || []) : [...current, ...(data.items || [])];
        COMPANY_UI.pages[pageKey] = data.page || {has_more:false,total:next.length};
        if (tab === 'domains') { COMPANY_UI.domains = next; $('#company-domains').innerHTML = companyDomainTable(next); renderCompanyDomainCount(); }
        else if (tab === 'assets') { COMPANY_UI.assets = next; $('#company-assets').innerHTML = companyAssetTable(next); }
        else if (kind === 'network') { COMPANY_UI.networkRecs = next; $('#company-network-recs').innerHTML = companyRecommendationTable(next, kind); }
        else { COMPANY_UI.domainRecs = next; $('#company-domain-recs').innerHTML = companyRecommendationTable(next, kind); }
        const sentinel = tab === 'domains' ? $('#company-domains-more') : tab === 'assets' ? $('#company-assets-more') : $('#' + (kind === 'network' ? 'company-network-recs-more' : 'company-domain-recs-more'));
        if (sentinel) sentinel.innerHTML = data.page?.has_more ? `<button class="btn" onclick="loadCompanySection('${tab}',false,'${kind}')">Load more</button>` : 'All rows loaded';
    } catch (error) { toast(error.message); }
    finally { COMPANY_UI.loading.delete(key); }
}

function rAddAsset() {
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co',{c:CO}))}">${esc(CO)}</a> / <b>Add Network Asset</b>`);
    $('#main').innerHTML = `<div class="row page-heading"><h2>Add Network Asset to ${esc(CO)}</h2></div><div class="card" style="max-width:720px"><p class="mut">Enter one IPv4/IPv6 address, CIDR range, or ASN.</p><label>IP, CIDR, or ASN *</label><input class="in" id="network-asset" style="width:100%;margin:8px 0" placeholder="8.8.8.0/24, 2001:db8::/32, or AS15169"><p class="resource-note">The prefix is never expanded into database rows. A bounded background check keeps only IPs already observed for this company family; large ranges start in review state while verification runs.</p><div class="row"><button class="btn grn" onclick="submitNetworkAsset()">Add</button><button class="btn" onclick="go('co')">Cancel</button></div></div>`;
}

async function submitNetworkAsset() {
    const asset = $('#network-asset').value.trim();
    if (!asset) return toast('Network asset required');
    const result = await api('/api/add_network_asset',{company:CO,asset});
    toast(result.message);
    if (result.ok) go('co');
}

async function removeNetworkAsset(id) {
    if (!await confirmUI('Delete this network asset?')) return;
    const result = await api('/api/delete_network_asset',{company:CO,id});
    toast(result.message);
    if (result.ok) loadCompanySection('assets', true);
}

function importForm(title, source, help) {
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co',{c:CO}))}">${esc(CO)}</a> / <b>${esc(title)}</b>`);
    $('#main').innerHTML = `<div class="row page-heading"><h2>${esc(title)} · ${esc(CO)}</h2></div><div class="card" style="max-width:820px"><p class="mut">${esc(help)}</p><textarea class="import-box" id="import-payload" placeholder="example.com\n*.api.example.com\n192.0.2.0/24\nAS64500"></textarea><p class="resource-note">Maximum 500 unique entries per import. Domains are added stopped; prefixes are not expanded; large networks remain review-only.</p><div class="row"><button class="btn grn" onclick="submitCompanyImport('${source}')">Import</button><button class="btn" onclick="go('co')">Cancel</button></div><div id="import-result" class="mut" style="margin-top:14px"></div></div>`;
}

function rBulkImport() { importForm('Bulk Upload','bulk','Paste one domain, wildcard domain, IP, CIDR, or ASN per line.'); }
function rHackerOneImport() { importForm('HackerOne Import','hackerone','Paste a downloaded HackerOne structured-scope JSON export, or paste asset identifiers one per line.'); }

async function submitCompanyImport(source) {
    const payload = $('#import-payload').value.trim();
    if (!payload) return toast('Paste scope data first');
    const result = await api('/api/import_company',{company:CO,payload,source});
    const report = result.report || {};
    $('#import-result').textContent = `Added ${num(report.domains)} domains and ${num(report.network_assets)} network assets · ${num(report.duplicates)} duplicates · ${num(report.invalid)} invalid`;
    toast(result.message);
}

async function handleRecommendation(kind, id, action) {
    if (action === 'accept') {
        const message = kind === 'domain'
            ? 'Accept this recommendation? It will create a stopped wildcard scope (target.com becomes *.target.com). Scanning will not start automatically.'
            : 'Accept this recommendation? It will only save the network prefix; large ranges remain review-only.';
        if (!await confirmUI(message)) return;
    }
    const result = await api('/api/recommendation',{company:CO,kind,id,action});
    toast(result.message);
    if (result.ok) loadCompanySection('recommendations', true, kind);
}

async function handleLoadedRecommendations(kind, action) {
    const items = kind === 'network' ? COMPANY_UI.networkRecs : COMPANY_UI.domainRecs;
    const ids = items.map(item => item.id).filter(Boolean);
    if (!ids.length) return toast('Load recommendations first');
    const verb = action === 'accept' ? 'Accept' : 'Dismiss';
    const warning = action === 'accept'
        ? `${verb} all ${ids.length} loaded recommendations? Accepted domains become stopped wildcard scopes. Scanning will not start automatically.`
        : `${verb} all ${ids.length} loaded recommendations? Only compact IDs are retained to prevent them from returning.`;
    if (!await confirmUI(warning)) return;
    const result = await api('/api/recommendation',{company:CO,kind,ids,action});
    toast(result.message);
    if (!result.ok) return;
    if (action === 'accept') await rCo();
    await loadCompanySection('recommendations', true, kind);
}

rTarget = async function () {
    const generation = DETAIL.generation;
    const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: TAB || 'overview', offset: 0, limit: PAGE_SIZE}));
    if (generation !== DETAIL.generation) return;
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co', {c: CO}))}">${esc(CO)}</a> / <b>${esc(data.scope || SC)}</b>`);
    const tabs = [['overview', 'Overview'], ['subdomains', 'Subdomains'], ['hosts', 'HTTP Services'], ['signals', 'Signals']];
    $('#main').innerHTML = `<div class="row page-heading"><h2>${esc(data.scope || SC)}</h2><span class="sp"></span><a class="btn" href="${esc(viewURL('co', {c: CO}))}">Back to company</a></div>${tabLinks('target', {c: CO, d: SC}, tabs, TAB)}<div id="tview"></div>`;
    const target = $('#tview');
    if (TAB === 'subdomains') {
        window._SUBS = data.subdomains || [];
        LAZY.page = data.page;
        target.innerHTML = `<div class="bar"><input class="in" id="sub-search" placeholder="Search HTTP-backed subdomains" aria-label="Search subdomains" oninput="filterSubdomains()"><span class="sp"></span><span class="mut" id="sub-count"></span></div><div class="tw"><table><thead><tr><th>Subdomain</th><th>HTTP</th><th>Services</th><th>First seen</th><th>Last seen</th></tr></thead><tbody id="sub-body"></tbody></table></div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
        renderSubdomains();
        watchMore(loadTargetSubdomains);
    } else if (TAB === 'hosts') {
        window._TH = data.hosts || [];
        LAZY.page = data.page;
        target.innerHTML = `<div class="row"><h3>HTTP Services</h3><span class="sp"></span><button class="btn sm" onclick="copyTargetHosts()">Copy loaded URLs</button></div>${serviceTable(window._TH)}<div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
        watchMore(loadTargetHosts);
    } else if (TAB === 'signals') {
        window._TE = data.events || [];
        LAZY.page = data.page;
        target.innerHTML = `<div id="target-events">${eventTable(window._TE, true)}</div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
        watchMore(loadTargetSignals);
    }
    else target.innerHTML = `<div class="grid">${[['HTTP subdomains', data.all], ['HTTP services', data.urls], ['DNS-only observations', data.dns_only_total], ['DNS-only last cycle', data.dns_only_last], ['IPs', data.ipcount], ['Runs retained', data.runs]].map(([label, count]) => `<div class="card metric"><span class="mut">${label}</span><strong>${num(count)}</strong></div>`).join('')}</div><div class="card"><h3>Explore this scope</h3><div class="row"><a class="btn" href="${esc(viewURL('target', {c: CO, d: SC, tab: 'subdomains'}))}">Browse subdomains</a><a class="btn" href="${esc(viewURL('target', {c: CO, d: SC, tab: 'hosts'}))}">Browse HTTP services</a></div></div>`;
};

function renderSubdomains() {
    const items = window._SUBS || [];
    $('#sub-count').textContent = `${num(LAZY.page?.total)} subdomains · ${num(items.length)} loaded`;
    $('#sub-body').innerHTML = items.map(item => `<tr><td>${hostLink(item.host)}</td><td>${liveBadge(item.http_live)}</td><td>${num(item.services)}</td><td class="mono mut">${fmt(item.first_seen)}</td><td class="mono mut">${fmt(item.last_seen)}</td></tr>`).join('') || emptyRow(5, 'No matching HTTP subdomains.');
    if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
}

let subdomainTimer = 0, subdomainRequest = 0;
function filterSubdomains() {
    clearTimeout(subdomainTimer);
    subdomainTimer = setTimeout(() => loadTargetSubdomains(true), 250);
}
async function loadTargetSubdomains(reset = false) {
    if (LAZY.loading) return;
    LAZY.loading = true;
    const request = ++subdomainRequest;
    try {
        const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: 'subdomains', q: $('#sub-search')?.value || '', offset: reset ? 0 : (window._SUBS || []).length, limit: PAGE_SIZE}));
        if (request !== subdomainRequest) return;
        window._SUBS = reset ? data.subdomains || [] : [...(window._SUBS || []), ...(data.subdomains || [])];
        LAZY.page = data.page;
        renderSubdomains();
        watchMore(loadTargetSubdomains);
    } finally { LAZY.loading = false; }
}
async function loadTargetHosts() {
    if (LAZY.loading) return;
    LAZY.loading = true;
    try {
        const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: 'hosts', offset: (window._TH || []).length, limit: PAGE_SIZE}));
        window._TH = [...(window._TH || []), ...(data.hosts || [])];
        LAZY.page = data.page;
        $('#tview .tw').outerHTML = serviceTable(window._TH);
        if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
        watchMore(loadTargetHosts);
    } finally { LAZY.loading = false; }
}
async function loadTargetSignals() {
    if (LAZY.loading) return;
    LAZY.loading = true;
    try {
        const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: 'signals', offset: (window._TE || []).length, limit: PAGE_SIZE}));
        window._TE = [...(window._TE || []), ...(data.events || [])];
        LAZY.page = data.page;
        $('#target-events').innerHTML = eventTable(window._TE, true);
        if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
        watchMore(loadTargetSignals);
    } finally { LAZY.loading = false; }
}

async function rSubdomain() {
    const generation = DETAIL.generation;
    const host = DETAIL.route.h || '';
    const data = await api('/api/subdomain?' + queryString({c: CO, d: SC, h: host}));
    if (generation !== DETAIL.generation) return;
    detailBreadcrumb(data.host);
    const tabs = [['overview', 'Overview'], ['dns', 'DNS History'], ['http', 'HTTP History'], ['signals', 'Signals']];
    $('#main').innerHTML = `<div class="row page-heading"><h2 class="mono">${esc(data.host)}</h2><span class="sp"></span>${liveBadge(data.dns_live, 'DNS')}${liveBadge(data.http_live, 'HTTP')}<span class="pill o">${num((data.events || []).length)} Signals</span></div><div class="card detail-card">${tabLinks('subdomain', {c: CO, d: SC, h: data.host}, tabs, TAB)}<div id="detail-view"></div></div>${historyNote(data.history_note)}`;
    const target = $('#detail-view');
    if (TAB === 'dns') {
        target.innerHTML = `<div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>Resolved</th><th>IPs</th></tr></thead><tbody>${newestFirst(data.dns_history).map(item => `<tr><td class="mono mut">${fmt(item.ts)}</td><td><span class="pill ${item.resolved ? 'g' : ''}">${item.resolved ? 'Yes' : 'No'}</span></td><td class="mono">${esc((item.ips || []).join(', ')) || '—'}</td></tr>`).join('') || emptyRow(3, 'No DNS snapshots recorded yet.')}</tbody></table></div>`;
    } else if (TAB === 'http') {
        target.innerHTML = (data.http_history || []).map(group => `<section class="history-group"><div class="row"><h3>${serviceLink(group.service)}</h3>${externalLink(group.service.url)}${statusBadge(group.service.status)}<span class="sp"></span>${liveBadge(group.service.live)}</div><div class="snapshot-grid"><div><span class="mut">Title</span><div>${esc(group.service.title) || '—'}</div></div><div><span class="mut">CDN</span><div>${esc(group.service.cdn) || '—'}</div></div><div><span class="mut">IP</span><div class="mono">${esc(group.service.ip) || '—'}</div></div></div>${snapshotTable(group.snapshots || [])}</section>`).join('') || '<p class="mut">No HTTP history recorded yet.</p>';
    } else if (TAB === 'signals') target.innerHTML = eventTable(data.events || [], false);
    else {
        const lifecycle = data.lifecycle || {};
        target.innerHTML = `<div class="overview-grid"><section><h3>Lifecycle</h3><dl class="lifecycle">${[['First Seen', fmt(lifecycle.first_seen)], ['Last Seen', fmt(lifecycle.last_seen)], ['First Resolved', fmt(lifecycle.first_resolved)]].map(([label, value]) => `<dt>${label}</dt><dd class="mono">${value}</dd>`).join('')}<dt>Ever Resolved</dt><dd>${lifecycle.ever_resolved === true ? '<span class="pill g">Yes</span>' : lifecycle.ever_resolved === false ? '<span class="pill">No</span>' : '<span class="mut">Unknown</span>'}</dd></dl></section><section><h3>Found By</h3>${(data.sources || []).map(source => `<div class="source-row"><span class="pill b">${esc(source.name)}</span><span class="mut">first ${fmt(source.first_seen)}</span></div>`).join('') || '<p class="mut">Source information was not recorded.</p>'}</section><section><h3>HTTP Services</h3>${(data.services || []).map(service => `<div class="service-summary"><div class="row">${externalLink(service.url)}${serviceLink(service)}<span class="pill mono">Port ${esc(service.port || (service.scheme === 'https' ? '443' : '80'))}</span>${liveBadge(service.live)}${statusBadge(service.status)}</div></div>`).join('') || '<p class="mut">No HTTP services observed.</p>'}</section></div>`;
    }
}

function snapshotTable(snapshots) {
    return `<div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>Status</th><th>Title</th><th>IP</th></tr></thead><tbody>${newestFirst(snapshots).map(item => `<tr><td class="mono mut">${fmt(snapshotTime(item))}</td><td>${statusBadge(item.status)}</td><td>${esc(item.title) || '—'}</td><td class="mono">${esc(item.ip) || '—'}</td></tr>`).join('') || emptyRow(4, 'No retained HTTP snapshots.')}</tbody></table></div>`;
}

async function rService() {
    const generation = DETAIL.generation;
    const url = DETAIL.route.u || '';
    const data = await api('/api/service?' + queryString({c: CO, d: SC, u: url}));
    if (generation !== DETAIL.generation) return;
    const snapshot = data.current;
    detailBreadcrumb(data.host, snapshot?.scheme ? snapshot.scheme + ':' + (snapshot.port || (snapshot.scheme === 'https' ? '443' : '80')) : data.url);
    $('#main').innerHTML = `<div class="row page-heading"><h2 class="mono">${externalLink(data.url)} ${esc(data.url)}</h2><span class="sp"></span>${liveBadge(data.live)}</div><section class="card detail-card"><h3>Current Snapshot</h3>${snapshot ? `<div class="snapshot-grid">${[['Status', statusBadge(snapshot.status)], ['Port', '<span class="mono">' + esc(snapshot.port || (snapshot.scheme === 'https' ? '443' : '80')) + '</span>'], ['Title', esc(snapshot.title) || '—'], ['IP', '<span class="mono">' + (esc(snapshot.ip) || '—') + '</span>'], ['CDN', esc(snapshot.cdn) || '—'], ['Content Length', snapshot.content_length === undefined || snapshot.content_length === null ? '—' : num(snapshot.content_length)], ['Scanned At (UTC)', '<span class="mono">' + fmt(snapshotTime(snapshot)) + '</span>']].map(([label, value]) => `<div><span class="mut">${label}</span><div>${value}</div></div>`).join('')}</div><div class="snapshot-section"><div class="mut">Technologies</div>${(snapshot.tech || []).map(tech => `<span class="chip">${esc(tech)}</span>`).join('') || '<span class="mut">Not detected</span>'}</div><div class="snapshot-section"><div class="mut">Response Headers</div><div class="table-scroll"><table><tbody>${Object.entries(snapshot.headers || {}).map(([key, value]) => `<tr><td class="mono mut">${esc(key)}</td><td class="mono">${esc(value)}</td></tr>`).join('') || emptyRow(2, snapshot.headers === null || snapshot.headers === undefined ? 'Response headers were not captured for this snapshot.' : 'No response headers.')}</tbody></table></div></div><div class="snapshot-section"><div class="mut">Response Body${snapshot.body_truncated ? ' (truncated)' : ''}</div><pre class="box response-body">${snapshot.body === null || snapshot.body === undefined ? 'Response body was not captured for this snapshot.' : snapshot.body === '' ? '(Empty response body)' : esc(snapshot.body)}</pre></div>` : '<p class="mut">No HTTP snapshot available.</p>'}</section><section class="card detail-card"><h3>Snapshot History</h3>${snapshotTable(data.snapshots || [])}</section><section class="card detail-card"><h3>Signals</h3>${eventTable(data.events || [], false)}</section>${historyNote(data.history_note)}`;
}

function serviceTable(items) {
    return `<div class="tw"><table><thead><tr><th>Service</th><th>Status</th><th>Live</th><th>Title</th><th>Technologies</th><th>CDN</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>${items.map(item => `<tr><td><div class="row">${externalLink(item.url)}${serviceLink(item)}</div><div class="mut small">${hostLink(item.host, item.company, item.domain)} · ${esc(item.company)} · ${esc(item.domain)}</div></td><td>${statusBadge(item.status)}</td><td>${liveBadge(item.live)}</td><td>${esc(item.title) || '—'}</td><td>${(item.tech || []).slice(0, 3).map(tech => `<span class="chip">${esc(tech)}</span>`).join('')}</td><td>${esc(item.cdn) || '—'}</td><td class="mono mut">${fmt(item.first_seen)}</td><td class="mono mut">${fmt(item.last_seen)}</td></tr>`).join('') || emptyRow(8, 'No matching HTTP services.')}</tbody></table></div>`;
}

rHosts = async function () {
    bc('<b>HTTP Services</b>');
    const generation = DETAIL.generation;
    const data = await api('/api/hosts?' + queryString({offset: 0, limit: PAGE_SIZE}));
    if (generation !== DETAIL.generation) return;
    HS = data.hosts || [];
    LAZY.page = data.page;
    const options = values => [...new Set(values.filter(Boolean))].sort().map(value => `<option value="${esc(value)}">${esc(value)}</option>`).join('');
    const facets = data.facets || {};
    $('#main').innerHTML = `<div class="row page-heading"><h2>HTTP Services</h2><span class="sp"></span><button class="btn" id="cp" onclick="copyAll()">Copy loaded</button><button class="btn" onclick="rHosts()">Refresh</button></div><div class="bar"><select id="fc" aria-label="Company" onchange="fH()"><option value="">All Companies</option>${options(facets.companies || [])}</select><select id="fa" aria-label="Scope" onchange="fH()"><option value="">All Scopes</option>${options(facets.scopes || [])}</select><select id="fl" aria-label="Live status" onchange="fH()"><option value="">All live states</option><option value="1">Live</option><option value="0">Offline</option><option value="unknown">Unknown</option></select><select id="fs" aria-label="HTTP status" onchange="fH()"><option value="">All Statuses</option><option value="2">2xx Success</option><option value="3">3xx Redirect</option><option value="4">4xx Client error</option><option value="5">5xx Server error</option><option value="0">No response</option></select><select id="fd" aria-label="CDN" onchange="fH()"><option value="">Any CDN</option>${options(facets.cdns || [])}</select><input class="in" id="fq" aria-label="Search services" placeholder="Search URL / title / tech" oninput="queueHostFilter()"><button class="btn pri" onclick="fH()">Filter</button></div><div class="row table-toolbar"><span class="mut">Sort by:</span>${[['first_seen', 'First Seen'], ['last_seen', 'Last Seen'], ['alive', 'Alive'], ['status', 'Status']].map(([key, title]) => `<button class="btn sm" data-s="${key}" onclick="HSORT=this.dataset.s;fH()">${title}</button>`).join('')}<span class="sp"></span><span class="mut small" id="host-count"></span></div><div id="host-table">${serviceTable(HS)}</div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
    renderHostCount();
    watchMore(() => loadHosts(false));
};

function renderHostCount() {
    window._HF = HS;
    $('#cp').textContent = `Copy all filtered (${num(LAZY.page?.total)})`;
    $('#host-count').textContent = `${num(LAZY.page?.total)} services · ${num(HS.length)} loaded`;
    document.querySelectorAll('[data-s]').forEach(button => button.classList.toggle('pri', button.dataset.s === HSORT));
    if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
}
let HOST_TIMER = null;
function queueHostFilter() { clearTimeout(HOST_TIMER); HOST_TIMER = setTimeout(() => fH(), 250); }
fH = function () { loadHosts(true); };
async function loadHosts(reset = false) {
    if (LAZY.loading) return;
    LAZY.loading = true;
    const value = id => $('#' + id)?.value || '';
    try {
        const data = await api('/api/hosts?' + queryString({offset: reset ? 0 : HS.length, limit: PAGE_SIZE, c: value('fc'), d: value('fa'), live: value('fl'), status: value('fs'), cdn: value('fd'), q: value('fq'), sort: HSORT}));
        HS = reset ? data.hosts || [] : [...HS, ...(data.hosts || [])];
        LAZY.page = data.page;
        $('#host-table').innerHTML = serviceTable(HS);
        renderHostCount();
        watchMore(() => loadHosts(false));
    } catch (error) { toast(error.message); }
    finally { LAZY.loading = false; }
}

function eventTarget(event) {
    const company = event.company || CO;
    const domain = event.domain || SC;
    let result = event.host ? hostLink(event.host, company, domain) : `<span class="mono">${esc(event.target)}</span>`;
    if (event.service_url) result += `<div class="small">${serviceLink({url: event.service_url, company, domain})}</div>`;
    return result;
}

function eventTable(events, includeTarget = true) {
    // Each view owns its row indexes so scanned text is never executable code.
    DETAIL.signalRows = events;
    return `<div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Type</th>${includeTarget ? '<th>Subdomain / Service</th>' : ''}<th>Details</th></tr></thead><tbody>${events.map((event, index) => `<tr><td class="mono mut">${fmt(event.ts)}</td><td>${severityBadge(event.sev)}</td><td>${esc(event.title || event.type)}${event.service_url ? `<div class="small mut">${esc(serviceLabel(event.service_url))}</div>` : ''}</td>${includeTarget ? '<td>' + eventTarget(event) + '</td>' : ''}<td><div class="signal-detail">${esc(event.detail || 'No details')}</div><button class="btn sm" onclick="showEvent(${index})">Details</button></td></tr>`).join('') || emptyRow(includeTarget ? 5 : 4, 'No signals.')}</tbody></table></div>`;
}

function serviceLabel(raw) {
    try { const url = new URL(raw); return url.protocol + (url.port || (url.protocol === 'https:' ? '443' : '80')); }
    catch (_) { return ''; }
}

function showEvent(index) {
    const event = DETAIL.signalRows[index];
    if (!event) return;
    $('#dt').innerHTML = severityBadge(event.sev) + ' ' + esc(event.title || event.type);
    $('#db').innerHTML = `<div class="mut small"><b>Target:</b> ${eventTarget(event)}<br><b>Company:</b> ${esc(event.company || CO)} · <b>Time:</b> ${fmt(event.ts)} UTC</div><pre class="box">${esc(event.detail || 'No details')}</pre>`;
    if (!$('#dlg').open) $('#dlg').showModal();
}

rSignals = async function () {
    const generation = DETAIL.generation;
    bc('<b>Signals</b>');
    const data = await api('/api/signals?' + queryString({offset: 0, limit: PAGE_SIZE}));
    if (generation !== DETAIL.generation) return;
    window._SG = data.events || [];
    LAZY.page = data.page;
    DETAIL.selected.clear();
    const options = values => [...new Set(values.filter(Boolean))].sort().map(value => `<option value="${esc(value)}">${esc(value)}</option>`).join('');
    const counts = Object.fromEntries(severityList.map(severity => [severity, 0]));
    window._SG.forEach(event => { if (!event.resolved && counts[event.sev] !== undefined) counts[event.sev]++; });
    $('#main').innerHTML = `<div class="row page-heading"><h2>Signals</h2><span class="sp"></span><button class="btn" onclick="rSignals()">Refresh</button></div><div class="bar severity-breakdown"><span class="mut small">Open signals (loaded):</span>${severityList.map(severity => `<span class="pill ${severityClass[severity]}" data-severity-count="${severity}">${severity[0] + severity.slice(1).toLowerCase()}: ${num(counts[severity])}</span>`).join('')}</div><div class="card signal-filters"><div class="row"><select id="gc" aria-label="Company" onchange="fS()"><option value="">All Companies</option>${options(window._SG.map(event => event.company))}</select><select id="gs" aria-label="Signal status" onchange="fS()"><option value="">All Statuses</option><option value="new">New</option><option value="resolved">Resolved</option></select><select id="gv" aria-label="Severity" onchange="fS()"><option value="">Severity</option>${severityList.map(severity => `<option>${severity}</option>`).join('')}</select><select id="gt" aria-label="Signal type" onchange="fS()"><option value="">Signal Type</option>${options(window._SG.map(event => event.type))}</select><select id="gtime" aria-label="Time range" onchange="fS()"><option value="">All time</option><option value="86400">Last 24 hours</option><option value="604800">Last 7 days</option><option value="2592000">Last 30 days</option></select><span class="sp"></span><button class="btn" onclick="toggleAdvancedSignals()" id="advanced-toggle" aria-expanded="false">☷ Advanced</button><button class="btn pri" onclick="fS()">Filter</button></div><div class="row advanced-signals" id="advanced-signals" hidden><input class="in" id="gq" aria-label="Search signals" placeholder="Search loaded signals" oninput="fS()"><select id="gd" aria-label="Scope" onchange="fS()"><option value="">All Scopes</option>${options(window._SG.map(event => event.domain))}</select><label class="small"><input type="checkbox" id="show-muted" onchange="fS()"> Show muted</label></div></div><div class="row table-toolbar"><span class="mut small" id="signal-count"></span><span class="sp"></span><button class="btn sm" id="resolve-selected" onclick="resolveSelectedSignals()" disabled>Resolve selected</button></div><div class="tw"><table><thead><tr><th><input type="checkbox" id="select-signals" aria-label="Select visible signals" onchange="selectVisibleSignals(this.checked)"></th><th>Time (UTC)</th><th>Severity</th><th>Type</th><th>Subdomain / Service</th><th>Details</th></tr></thead><tbody id="signal-body"></tbody></table></div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
    fS();
    watchMore(loadSignals);
};

async function loadSignals() {
    if (LAZY.loading) return;
    LAZY.loading = true;
    try {
        const data = await api('/api/signals?' + queryString({offset: (window._SG || []).length, limit: PAGE_SIZE}));
        window._SG = [...(window._SG || []), ...(data.events || [])];
        LAZY.page = data.page;
        fS();
        watchMore(loadSignals);
    } finally { LAZY.loading = false; }
}

function toggleAdvancedSignals() {
    const panel = $('#advanced-signals');
    panel.hidden = !panel.hidden;
    $('#advanced-toggle').setAttribute('aria-expanded', String(!panel.hidden));
}

fS = function () {
    if (!$('#signal-body')) return;
    document.querySelectorAll('[data-severity-count]').forEach(element => {
        const severity = element.dataset.severityCount;
        const count = (window._SG || []).filter(event => !event.resolved && event.sev === severity).length;
        element.textContent = severity[0] + severity.slice(1).toLowerCase() + ': ' + num(count);
    });
    const value = id => $('#' + id)?.value || '';
    const query = value('gq').toLowerCase();
    const since = value('gtime') ? Date.now() / 1000 - Number(value('gtime')) : 0;
    const items = (window._SG || []).filter(event => ($('#show-muted').checked || !event.muted) && (!value('gc') || event.company === value('gc')) && (!value('gd') || event.domain === value('gd')) && (!value('gv') || event.sev === value('gv')) && (!value('gt') || event.type === value('gt')) && (!value('gs') || (value('gs') === 'resolved') === !!event.resolved) && Number(event.ts || 0) >= since && (!query || (event.target + ' ' + event.detail + ' ' + event.title).toLowerCase().includes(query)));
    items.sort((a, b) => Number(b.ts || 0) - Number(a.ts || 0));
    window._SF = items.slice(0, 600);
    DETAIL.signalRows = window._SF;
    $('#signal-count').textContent = `${num(items.length)} matching · ${num((window._SG || []).length)} of ${num(LAZY.page?.total)} loaded`;
    if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
    $('#signal-body').innerHTML = window._SF.map((event, index) => `<tr class="${event.muted ? 'muted-row' : ''}"><td><input type="checkbox" aria-label="Select signal ${index + 1}" data-signal-index="${index}" onchange="selectSignal(${index},this.checked)" ${DETAIL.selected.has(event.id) ? 'checked' : ''}></td><td class="mono mut">${fmt(event.ts)}</td><td>${severityBadge(event.sev)}</td><td>${esc(event.title || event.type)}${event.muted ? ' <span class="pill">Muted</span>' : ''}</td><td>${eventTarget(event)}<div class="small mut">${esc(event.company)} · ${esc(event.domain)}</div></td><td><button class="btn sm" onclick="showEvent(${index})">Details</button><button class="btn sm" onclick="resolve(${index})">${event.resolved ? 'Reopen' : 'Resolve'}</button></td></tr>`).join('') || emptyRow(6, 'No matching signals.');
    updateSelection();
};

function selectSignal(index, selected) {
    const event = window._SF[index];
    if (!event || !event.id) return;
    if (selected) DETAIL.selected.add(event.id);
    else DETAIL.selected.delete(event.id);
    updateSelection();
}

function selectVisibleSignals(selected) {
    window._SF.forEach((event, index) => selectSignal(index, selected));
    document.querySelectorAll('[data-signal-index]').forEach(input => input.checked = selected);
    updateSelection();
}

function updateSelection() {
    const visible = window._SF || [];
    const selected = visible.filter(event => DETAIL.selected.has(event.id));
    const unresolved = selected.filter(event => !event.resolved);
    if ($('#select-signals')) {
        $('#select-signals').checked = visible.length > 0 && selected.length === visible.length;
        $('#select-signals').indeterminate = selected.length > 0 && selected.length < visible.length;
    }
    if ($('#resolve-selected')) {
        $('#resolve-selected').disabled = !unresolved.length;
        $('#resolve-selected').textContent = unresolved.length ? `Resolve selected (${num(unresolved.length)})` : 'Resolve selected';
    }
}

resolve = async function (index) {
    const event = window._SF[index];
    if (!event?.id) return;
    try {
        await api('/api/resolve', {id: event.id, resolved: !event.resolved});
        event.resolved = !event.resolved;
        fS();
    } catch (error) { toast(error.message); }
};

async function resolveSelectedSignals() {
    const selected = (window._SF || []).filter(event => DETAIL.selected.has(event.id) && !event.resolved);
    const button = $('#resolve-selected');
    button.disabled = true;
    try {
        for (const event of selected) {
            await api('/api/resolve', {id: event.id, resolved: true});
            event.resolved = true;
            DETAIL.selected.delete(event.id);
        }
        toast(`Resolved ${num(selected.length)} signals`);
    } catch (error) { toast(error.message); }
    fS();
}

sigDet = showEvent;
window.addEventListener('hashchange', () => {
    if ($('#dlg').open) $('#dlg').close();
    renderRoute();
});
renderRoute();

