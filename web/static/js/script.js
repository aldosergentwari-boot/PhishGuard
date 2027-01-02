
'use strict';

const API = {
    analyze: '/api/analyze',
    history: '/api/history',
    status: '/api/status',
    plans: '/api/billing/plans',
    subscription: '/api/billing/me',
    ads: '/api/ads/config',
    csrf: '/api/auth/csrf',
    authMe: '/api/auth/me',
    login: '/api/auth/login',
    register: '/api/auth/register',
    logout: '/api/auth/logout'
};

const MODE_STORAGE_KEY = 'phishguard.onlineMode';

const PAGE_NAMES = {
    overview: 'Overview',
    scanner: 'URL Scanner',
    history: 'Scan History',
    intelligence: 'Intelligence',
    about: 'About Project',
    adpreferences: 'Advertising Preferences',
    pricing: 'Plans & Pricing',
    account: 'My Account',
    notifications: 'Notifications',
    payments: 'Payment History',
    admin: 'Owner Console'
};

const state = {
    historyPage: 0,
    pageSize: 10,
    historyTotal: 0,
    historySearch: '',
    historyFilter: 'all',
    searchTimer: null,
    lastHistoryRecords: [],
    lastOverviewRecords: [],
    onlineMode: true,       // PhishGuard uses the online security service
    internet: null,         // true / false once /api/status has answered
    authenticated: false,
    account: null,
    planId: 'guest',
    scanLimit: 10,
    lastSecurityEventId: null,
    overviewRefreshing: false
};

let userProfileImageDraft;
let userProfileImageChanged = false;

const $ = (id) => document.getElementById(id);

/* =========================================
   1. GENERAL HELPERS
========================================= */

function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (character) => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    })[character]);
}

function showToast(message, type = 'info') {
    const container = $('toastContainer');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;

    container.appendChild(toast);

    window.setTimeout(() => {
        toast.classList.add('toast-hide');

        window.setTimeout(() => toast.remove(), 300);
    }, 3500);
}

/* =========================================
   2. API REQUEST HANDLER
========================================= */

async function apiRequest(url, options = {}) {
    const response = await fetch(url, {
        credentials: 'same-origin',
        ...options,
        headers: {
            ...(options.body
                ? { 'Content-Type': 'application/json' }
                : {}),
            ...(options.headers || {})
        }
    });

    let payload;

    try {
        payload = await response.json();
    } catch {
        throw new Error(
            `Server returned an invalid response (HTTP ${response.status}).`
        );
    }

    if (!response.ok || payload?.success === false) {
        const error = new Error(
            payload?.message ||
            payload?.error ||
            `Request failed (HTTP ${response.status}).`
        );
        error.code = payload?.code || null;
        error.payload = payload;
        error.status = response.status;
        throw error;
    }

    return payload;
}

function unwrapData(response) {
    return response?.data &&
        typeof response.data === 'object'
        ? response.data
        : response;
}

/* =========================================
   3. HISTORY DATA EXTRACTION
========================================= */

function extractHistory(response) {
    const payload = unwrapData(response);

    const records = Array.isArray(payload?.scans)
        ? payload.scans
        : Array.isArray(payload?.history)
            ? payload.history
            : Array.isArray(payload?.items)
                ? payload.items
                : Array.isArray(payload?.records)
                    ? payload.records
                    : [];

    const rawSummary = payload?.summary || {};

    const total = Number(
        payload?.total ??
        rawSummary.total ??
        records.length
    );

    const phishing = Number(
        rawSummary.phishing ??
        records.filter(isPhishing).length
    );

    const suspicious = Number(
        rawSummary.suspicious ??
        records.filter(isSuspicious).length
    );

    const legitimate = Number(
        rawSummary.legitimate ??
        records.filter(record =>
            getPrediction(record) === 'LEGITIMATE'
        ).length
    );

    return {
        records,
        total: Number.isFinite(total) ? total : records.length,

        summary: {
            total: Number.isFinite(Number(rawSummary.total))
                ? Number(rawSummary.total)
                : (Number.isFinite(total) ? total : records.length),

            phishing: Number.isFinite(phishing) ? phishing : 0,

            suspicious: Number.isFinite(suspicious) ? suspicious : 0,

            legitimate: Number.isFinite(legitimate)
                ? legitimate
                : 0
        }
    };
}

/* =========================================
   4. DATA FORMATTERS
========================================= */

function getPrediction(record) {
    const prediction =
        record?.final_prediction ??
        record?.prediction ??
        record?.ml_result?.prediction ??
        'UNKNOWN';

    return String(prediction).toUpperCase();
}

function isPhishing(record) {
    return getPrediction(record) === 'PHISHING';
}

function isSuspicious(record) {
    return getPrediction(record) === 'SUSPICIOUS';
}

function getRisk(record) {
    const value =
        record?.final_risk_score ??
        record?.risk_score ??
        record?.ml_result?.risk_score ??
        0;

    return Math.max(0, Math.min(100, Number(value) || 0));
}

function getConfidence(record) {
    if (record?.ml_confidence_applicable === false) return null;

    const value = Number(
        record?.ml_confidence ??
        record?.confidence ??
        record?.model_confidence ??
        record?.ml_result?.confidence ??
        0
    );

    if (!Number.isFinite(value)) return 0;

    return Math.max(
        0,
        Math.min(100, value <= 1 ? value * 100 : value)
    );
}

function getUrl(record) {
    return (
        record?.url ??
        record?.submitted_url ??
        record?.original_url ??
        'Unknown URL'
    );
}

function getDomain(record) {
    if (record?.domain) return record.domain;

    try {
        return new URL(getUrl(record)).hostname;
    } catch {
        return getUrl(record);
    }
}

function getScanId(record) {
    return record?.id ?? record?.scan_id ?? '—';
}

function formatDate(value) {
    if (!value) return '—';

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return String(value);
    }

    return date.toLocaleString();
}

function resultBadge(record) {
    const prediction = getPrediction(record);

    if (prediction === 'PHISHING') {
        return '<span class="result-badge phishing">PHISHING</span>';
    }

    if (prediction === 'SUSPICIOUS') {
        return '<span class="result-badge suspicious">SUSPICIOUS</span>';
    }

    if (prediction === 'LEGITIMATE') {
        return '<span class="result-badge legitimate">NO THREAT</span>';
    }

    return '<span class="result-badge">UNKNOWN</span>';
}

function riskMarkup(record) {
    const risk = getRisk(record);

    const riskClass = risk >= 80
        ? 'risk-high'
        : risk >= 35
            ? 'risk-medium'
            : 'risk-low';

    return `
        <span class="risk-value ${riskClass}">
            ${risk.toFixed(2)}%
        </span>
    `;
}


/* =========================================
   5. OVERVIEW - FIXED VERSION
========================================= */

// Load the recent overview plus the complete history window allowed by the
// user's plan. The trend chart needs more than the ten rows shown in the table.
async function getOverviewData() {
    const fetchPage = async (limit, offset) => {
        const response = await fetch(`/api/history?limit=${limit}&offset=${offset}`, {
            method: 'GET',
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' },
            cache: 'no-store'
        });
        if (!response.ok) throw new Error(`HTTP Error: ${response.status}`);
        const result = await response.json();
        if (result.success === false) {
            throw new Error(result.message || result.error || 'Unable to load overview data.');
        }
        return result.data ?? result;
    };

    const data = await fetchPage(10, 0);
    const records = Array.isArray(data.scans)
        ? data.scans
        : Array.isArray(data.history)
            ? data.history
            : Array.isArray(data.records)
                ? data.records
                : [];
    const summary = data.summary ?? {};
    const total = Number(summary.total ?? data.total ?? records.length);
    const phishing = Number(summary.phishing ?? records.filter(isPhishing).length);
    const suspicious = Number(summary.suspicious ?? records.filter(isSuspicious).length);
    const legitimate = Number(summary.legitimate ??
        records.filter(record => getPrediction(record) === 'LEGITIMATE').length);

    const chartRecords = [...records];
    const visibleTotal = Math.max(records.length, Number(data.total) || 0);
    for (let offset = records.length; offset < visibleTotal; offset += 100) {
        const page = await fetchPage(100, offset);
        const pageRecords = Array.isArray(page.scans) ? page.scans
            : Array.isArray(page.history) ? page.history
                : Array.isArray(page.records) ? page.records : [];
        if (!pageRecords.length) break;
        chartRecords.push(...pageRecords);
    }

    // Analytics are sourced from retained usage events, not deletable history.
    const analysisResponse = await fetch('/api/scan-analysis?days=7', {
        method: 'GET',
        credentials: 'same-origin',
        headers: { 'Accept': 'application/json' },
        cache: 'no-store'
    });
    if (!analysisResponse.ok) throw new Error(`HTTP Error: ${analysisResponse.status}`);
    const analysisPayload = await analysisResponse.json();
    if (analysisPayload.success === false) {
        throw new Error(analysisPayload.error || 'Unable to load scan analysis.');
    }
    const analysisRecords = analysisPayload.data?.records || [];

    return { records, chartRecords, analysisRecords, total, phishing, suspicious, legitimate };
}


function startMonthEndCountdown(elementId) {
    const element = document.getElementById(elementId);
    if (!element) return;
    const update = () => {
        const now = new Date();
        const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
        const nextMonthUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1);
        // Count only full calendar days after today; today is never included.
        const days = Math.max(0, Math.round((nextMonthUtc - todayUtc) / 86400000) - 1);
        const value = element.querySelector("strong");
        const detail = element.querySelector("small");
        if (value) value.textContent = String(days);
        if (detail) detail.textContent = "DAYS REMAINING AFTER TODAY";
        element.setAttribute("aria-label", days + " days remaining after today in the UTC month");
    };
    update();
    window.setInterval(update, 60000);
}

// Update the four statistic cards
function updateOverviewCards(data) {
    const elements = {
        total: $('totalScans'),
        phishing: $('phishingCount'),
        suspicious: $('suspiciousCount'),
        legitimate: $('legitimateCount'),
        donutTotal: $('donutTotal'),
        legendPhishing: $('legendPhishing'),
        legendSuspicious: $('legendSuspicious'),
        legendLegitimate: $('legendLegitimate')
    };

    if (elements.total) {
        elements.total.textContent = data.total.toLocaleString();
    }

    if (elements.phishing) {
        elements.phishing.textContent = data.phishing.toLocaleString();
    }

    if (elements.suspicious) {
        elements.suspicious.textContent = data.suspicious.toLocaleString();
    }

    if (elements.legitimate) {
        elements.legitimate.textContent = data.legitimate.toLocaleString();
    }

    if (elements.donutTotal) {
        elements.donutTotal.textContent = data.total.toLocaleString();
    }

    if (elements.legendPhishing) {
        elements.legendPhishing.textContent = data.phishing.toLocaleString();
    }

    if (elements.legendSuspicious) {
        elements.legendSuspicious.textContent = data.suspicious.toLocaleString();
    }

    if (elements.legendLegitimate) {
        elements.legendLegitimate.textContent = data.legitimate.toLocaleString();
    }


    updateOverviewDonut(data);
}

function renderOverviewInsights(records, historyRecords = records) {
    const gauge = $('overviewRiskGauge');
    const averageNode = $('overviewAverageRisk');
    const levelNode = $('overviewRiskLevel');
    const sampleNode = $('overviewRiskSample');
    const scaleNode = gauge?.querySelector('.cyber-gauge-inner span');
    const trend = $('overviewThreatTrend');
    const rows = Array.isArray(records) ? records : [];
    // Risk Gauge reflects only records still present in Scan History. The
    // weekly activity chart continues to use the retained analytics ledger.
    const riskRows = Array.isArray(historyRecords) ? historyRecords : [];
    const scored = riskRows.map(record => {
        const raw = record?.final_risk_score ?? record?.risk_score ?? record?.ml_result?.risk_score;
        return raw === null || raw === undefined || raw === '' ? null : Number(raw);
    }).filter(value => Number.isFinite(value) && value >= 0 && value <= 100);

    if (gauge && averageNode) {
        if (!scored.length) {
            averageNode.textContent = '—';
            gauge.style.setProperty('--risk-angle', '0deg');
            if (scaleNode) scaleNode.hidden = true;
            if (levelNode) levelNode.textContent = 'No scan history available';
        } else {
            const average = scored.reduce((sum, value) => sum + value, 0) / scored.length;
            averageNode.textContent = average.toFixed(1);
            gauge.style.setProperty('--risk-angle', (average * 3.6) + 'deg');
            if (scaleNode) scaleNode.hidden = false;
            if (levelNode) levelNode.textContent = average >= 70 ? 'HIGH RISK' : average >= 35 ? 'MEDIUM RISK' : 'LOW RISK';
        }
    }
    if (sampleNode) sampleNode.textContent = scored.length
        ? scored.length + ' scored record' + (scored.length === 1 ? '' : 's') + ' loaded'
        : 'Scan history is empty';
    // Show the current Monday-to-Sunday calendar week only. Previous
    // weeks must disappear automatically when the calendar week changes.
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const mondayOffset = (today.getDay() + 6) % 7;
    const weekStart = new Date(today);
    weekStart.setDate(today.getDate() - mondayOffset);
    const days = Array.from({length: 7}, (_, index) => {
        const day = new Date(weekStart);
        day.setDate(weekStart.getDate() + index);
        return day;
    });
    const validDates = rows.map(record => {
        // Usage events may predate analytics metadata; their timestamps still
        // count toward activity even when a deleted history row removed details.
        const raw = record?.scanned_at ?? record?.created_at;
        const date = raw ? new Date(raw) : null;
        return date && !Number.isNaN(date.getTime()) ? date : null;
    }).filter(Boolean);
    const counts = days.map(day => {
        const key = day.toDateString();
        return validDates.filter(date => date.toDateString() === key).length;
    });
    const weekTotal = $('userWeekTotal')?.querySelector('strong');
    if (weekTotal) weekTotal.textContent = counts.reduce((sum, count) => sum + count, 0).toLocaleString();

    // Keep the seven original columns; clip the smooth wave fill to each bar.
    const maxCount = Math.max(1, ...counts);
    const left = 70, step = 93, baseline = 150, maxWaveHeight = 90;
    const points = counts.map((count,index)=>({
        x:left+(index*step), y:baseline-((count/maxCount)*maxWaveHeight), count,
        day:days[index].toLocaleDateString(undefined,{weekday:'short'})
    }));
    const wave = points.reduce((path,point,index)=>{
        if(index===0)return 'M '+point.x+' '+point.y;
        const previous=points[index-1],middle=(previous.x+point.x)/2;
        return path+' C '+middle+' '+previous.y+', '+middle+' '+point.y+', '+point.x+' '+point.y;
    },'');
    const area = wave+' L '+points[points.length-1].x+' '+baseline+' L '+points[0].x+' '+baseline+' Z';
    const bars = points.map(point=>
        '<g><title>'+point.count+' scan(s) on '+escapeHtml(point.day)+'</title>'+
        '<rect x="'+(point.x-14)+'" y="60" width="28" height="90" rx="4" class="cyber-wave-track"/>'+
        '<text x="'+point.x+'" y="49" class="cyber-wave-value">'+point.count+'</text>'+
        '<text x="'+point.x+'" y="168" class="cyber-wave-day">'+escapeHtml(point.day)+'</text></g>'
    ).join('');
    const clips = points.map(point=>'<rect x="'+(point.x-14)+'" y="60" width="28" height="90" rx="4"/>').join('');

    if (!trend) return;

    trend.innerHTML = '<svg class="cyber-wave-svg" viewBox="0 0 700 188" role="img" aria-label="Seven day scan analysis columns with a continuous wave-shaped fill">'+
        '<defs><linearGradient id="scanWaveFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#24c9f4" stop-opacity=".92"/><stop offset="48%" stop-color="#278fe9" stop-opacity=".72"/><stop offset="100%" stop-color="#514bd8" stop-opacity=".42"/></linearGradient><linearGradient id="scanWaveLine" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#35d8ed"/><stop offset="55%" stop-color="#259df0"/><stop offset="100%" stop-color="#655cf0"/></linearGradient><clipPath id="scanWaveBars">'+clips+'</clipPath></defs>'+
        bars+'<path d="'+area+'" class="cyber-wave-fill" clip-path="url(#scanWaveBars)"/>'+
        '<path d="'+wave+'" class="cyber-wave-line"/></svg>';
}


// Update the threat distribution chart
function updateOverviewDonut(data) {
    const donut = $('donutChart');

    if (!donut) return;

    const phishing = Number(data.phishing) || 0;
    const suspicious = Number(data.suspicious) || 0;
    const legitimate = Number(data.legitimate) || 0;

    const total = phishing + suspicious + legitimate;

    if (total === 0) {
        donut.style.background = 'conic-gradient(#263449 0% 100%)';
        return;
    }

    const phishingPercentage = (phishing / total) * 100;
    const suspiciousPercentage = (suspicious / total) * 100;
    const legitimatePercentage = (legitimate / total) * 100;

    const phishingEnd = phishingPercentage;
    const suspiciousEnd = phishingEnd + suspiciousPercentage;

    donut.style.background = `
        conic-gradient(
            #ff6278 0% ${phishingEnd}%,
            #f59e0b ${phishingEnd}% ${suspiciousEnd}%,
            #35d69a ${suspiciousEnd}% 100%
        )
    `;
}

// Display latest five scans
function renderRecentScans(records) {
    const tbody = $('recentScans');

    if (!tbody) return;

    if (!records || records.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="5" class="empty-cell">
                    No scan records found.
                </td>
            </tr>
        `;
        return;
    }

    const latestRecords = [...records]
        .sort((a, b) => {
            const dateA = new Date(a.scanned_at ?? a.created_at ?? 0).getTime();
            const dateB = new Date(b.scanned_at ?? b.created_at ?? 0).getTime();
            return dateB - dateA;
        })
        .slice(0, 5);

    tbody.innerHTML = latestRecords.map(record => {
        const domain = getDomain(record);
        const url = getUrl(record);
        const risk = getRisk(record);
        const prediction = getPrediction(record);

        const badge = resultBadge(record);

        let riskClass = 'risk-low';

        if (risk >= 80) {
            riskClass = 'risk-high';
        } else if (risk >= 35) {
            riskClass = 'risk-medium';
        }

        return `
            <tr data-id="${escapeHtml(getScanId(record))}">
                <td>
                    <strong>${escapeHtml(domain)}</strong>
                    <small class="table-subtext">
                        ${escapeHtml(url)}
                    </small>
                </td>

                <td>${badge}</td>

                <td>
                    <span class="risk-value ${riskClass}">
                        ${risk.toFixed(2)}%
                    </span>
                </td>

                <td>${displayDetectionMode(record.detection_mode)}</td>

                <td>
                    ${escapeHtml(formatDate(record.scanned_at ?? record.created_at))}
                </td>
            </tr>
        `;
    }).join('');

    labelTableCells(tbody, RECENT_COLUMNS);
}

// Main overview function
async function loadOverview(silent = false) {
    if (state.overviewRefreshing) return;
    state.overviewRefreshing = true;
    const tbody = $('recentScans');
    if (tbody && !silent && !state.lastOverviewRecords.length) tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">Loading scan history...</td></tr>';
    try {
        const data = await getOverviewData();
        const previousId = state.lastSecurityEventId;
        const newest = data.records[0];
        const newestId = newest ? String(getScanId(newest)) : null;
        state.lastOverviewRecords = data.records;
        if (newestId) {
            if (previousId && newestId !== previousId && (isPhishing(newest) || isSuspicious(newest))) {
                showToast((isPhishing(newest) ? 'New phishing threat detected: ' : 'New suspicious URL detected: ') + (getDomain(newest) || 'unknown domain'), 'warning');
            }
            state.lastSecurityEventId = newestId;
        }
        updateOverviewCards(data);
        renderOverviewInsights(data.analysisRecords || data.chartRecords || data.records, data.chartRecords || data.records);
        renderRecentScans(data.records);
    } catch (error) {
        console.error('[PhishGuard] Overview error:', error);
        if (tbody && !silent) tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">Failed to load scan activity: ' + escapeHtml(error.message) + '</td></tr>';
        if (!silent) showToast('Overview could not be loaded: ' + error.message, 'error');
    } finally { state.overviewRefreshing = false; }
}

/* =========================================
   6. PAGE NAVIGATION
========================================= */

function setActivePage(pageName) {
    if (!PAGE_NAMES[pageName]) return;

    document.querySelectorAll('.page').forEach(page => {
        page.classList.remove('active');
    });

    const page = $(`page-${pageName}`);

    if (page) {
        page.classList.add('active');
    }

    document.querySelectorAll('.nav-link[data-page]').forEach(button => {
        button.classList.toggle(
            'active',
            button.dataset.page === pageName
        );
    });

    if ($('breadcrumbPage')) {
        $('breadcrumbPage').textContent = PAGE_NAMES[pageName];
    }

    setSidebar(false);

    if (pageName === 'overview') {
        loadOverview();
    }

    if (pageName === 'history') {
        loadHistory();
    }

    if (pageName === 'notifications') {
        void loadAccountNotifications();
    }

    if (pageName === 'account') {
        loadAccount();
    }

    if (pageName === 'payments') {
        if (state.authenticated) {
            loadAccountPayments();
        } else {
            apiRequest(API.authMe).then(auth => {
                state.authenticated = Boolean(auth.authenticated);
                if (state.authenticated) loadAccountPayments();
                else $('accountPaymentHistory').innerHTML = '<p class="account-notifications-empty">Sign in from My Account to view your payment history.</p>';
            }).catch(error => {
                $('accountPaymentHistory').innerHTML = '<p class="account-notifications-empty">' + escapeHtml(error.message) + '</p>';
            });
        }
    }
}

function goToPage(pageName) {
    setActivePage(pageName);

    window.scrollTo({
        top: 0,
        behavior: 'smooth'
    });
}

/* =========================================
   7. SCAN HISTORY TABLE
========================================= */

function renderHistory(records) {
    const tbody = $('historyTable');

    if (!tbody) return;

    if (!records.length) {
        tbody.innerHTML = `
            <tr>
                <td colspan="7" class="empty-cell">
                    No matching scan records found.
                </td>
            </tr>
        `;

        return;
    }

    tbody.innerHTML = records.map(record => {
        const id = getScanId(record);

        return `
            <tr data-id="${escapeHtml(id)}">
                <td>#${escapeHtml(id)}</td>

                <td>
                    <strong>${escapeHtml(getDomain(record))}</strong>
                    <small class="table-subtext">
                        ${escapeHtml(getUrl(record))}
                    </small>
                </td>

                <td>${resultBadge(record)}</td>

                <td>${riskMarkup(record)}</td>

                <td>${escapeHtml(displayDetectionMode(record.detection_mode))}</td>

                <td>
                    ${escapeHtml(
                        formatDate(record.scanned_at ?? record.created_at)
                    )}
                </td>

                <td>
                    <div class="table-actions">
                        <button
                            class="text-button"
                            data-action="details"
                            data-id="${escapeHtml(id)}">
                            Details
                        </button>

                        <button
                            class="text-button"
                            data-action="delete"
                            data-id="${escapeHtml(id)}">
                            Delete
                        </button>
                    </div>
                </td>
            </tr>
        `;
    }).join('');

    labelTableCells(tbody, HISTORY_COLUMNS);
}

function updatePagination(total, currentCount) {
    const first = total === 0
        ? 0
        : state.historyPage * state.pageSize + 1;

    const last = Math.min(
        state.historyPage * state.pageSize + currentCount,
        total
    );

    if ($('paginationInfo')) {
        $('paginationInfo').textContent = `${first}–${last} of ${total}`;
    }

    if ($('historyCount')) {
        $('historyCount').textContent =
            `${total} record${total === 1 ? '' : 's'} found`;
    }

    if ($('prevPage')) {
        $('prevPage').disabled = state.historyPage <= 0;
    }

    if ($('nextPage')) {
        $('nextPage').disabled =
            (state.historyPage + 1) * state.pageSize >= total;
    }
}

async function loadHistory() {
    const tbody = $('historyTable');

    if (tbody) {
        tbody.innerHTML = `
            <tr>
                <td colspan="7" class="empty-cell">
                    Loading history...
                </td>
            </tr>
        `;
    }

    const params = new URLSearchParams({
        limit: String(state.pageSize),
        offset: String(state.historyPage * state.pageSize),
        search: state.historySearch,
        filter: state.historyFilter
    });

    try {
        const response = await apiRequest(
            `${API.history}?${params.toString()}`
        );

        const result = extractHistory(response);

        state.lastHistoryRecords = result.records;
        state.historyTotal = result.total;

        renderHistory(result.records);

        updatePagination(
            result.total,
            result.records.length
        );

    } catch (error) {
        console.error('History loading failed:', error);

        if (tbody) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="7" class="empty-cell">
                        Could not load history:
                        ${escapeHtml(error.message)}
                    </td>
                </tr>
            `;
        }

        if ($('historyCount')) {
            $('historyCount').textContent = 'Unable to load records';
        }

        if ($('paginationInfo')) {
            $('paginationInfo').textContent = '—';
        }

        showToast(
            `Scan history could not be loaded: ${error.message}`,
            'error'
        );
    }
}

/* =========================================
   8. SCAN DETAILS
========================================= */

function collectIndicators(record) {
    const indicators = record?.indicators;
    const entries = [];

    if (Array.isArray(indicators)) {
        return indicators.map(item =>
            typeof item === 'string'
                ? item
                : JSON.stringify(item)
        );
    }

    if (indicators && typeof indicators === 'object') {
        Object.entries(indicators).forEach(([group, values]) => {

            if (Array.isArray(values)) {
                values.forEach(value => {
                    entries.push(
                        `${group.replaceAll('_', ' ')}: ${
                            typeof value === 'string'
                                ? value
                                : JSON.stringify(value)
                        }`
                    );
                });

            } else if (values && typeof values === 'object') {

                Object.entries(values).forEach(([key, value]) => {
                    entries.push(
                        `${group}: ${key.replaceAll('_', ' ')} = ${String(value)}`
                    );
                });

            } else if (values) {
                entries.push(`${group}: ${String(values)}`);
            }
        });
    }

    if (!entries.length && Array.isArray(record?.decision_sources)) {
        record.decision_sources.forEach(source => {
            entries.push(String(source));
        });
    }

    return entries;
}

function renderDetails(record) {
    const content = $('detailsContent');

    if (!content) return;

    const indicators = collectIndicators(record);
    const prediction = getPrediction(record);

    content.innerHTML = `
        <div class="details-grid">

            <div>
                <span>SCAN ID</span>
                <strong>#${escapeHtml(getScanId(record))}</strong>
            </div>

            <div>
                <span>CLASSIFICATION</span>
                <strong>${escapeHtml(prediction)}</strong>
            </div>

            <div>
                <span>RISK SCORE</span>
                <strong>${getRisk(record).toFixed(2)}%</strong>
            </div>

            <div>
                <span>ML CONFIDENCE</span>
                <strong>${getConfidence(record) === null ? "N/A" : `${getConfidence(record).toFixed(2)}%`}</strong>
            </div>

            <div>
            <div>
                <span>DATE</span>
                <strong>
                    ${escapeHtml(
                        formatDate(record.scanned_at ?? record.created_at)
                    )}
                </strong>
            </div>

        </div>

        <div class="details-url">
            <span>SUBMITTED URL</span>
            <p>${escapeHtml(getUrl(record))}</p>
        </div>

        <div class="details-url">
            <span>DOMAIN</span>
            <p>${escapeHtml(getDomain(record))}</p>
        </div>

        <div class="details-indicators">
            <h3>Detection sources & indicators</h3>

            ${
                indicators.length
                    ? `<ul>${indicators.map(item =>
                        `<li>${escapeHtml(item)}</li>`
                    ).join('')}</ul>`
                    : '<p>No additional indicators were recorded for this scan.</p>'
            }
        </div>
    `;

    const modal = $('detailsModal');

    if (modal) {
        modal.hidden = false;
    }
}

async function openDetails(id) {
    try {
        const response = await apiRequest(
            `${API.history}/${encodeURIComponent(id)}`
        );

        const payload = unwrapData(response);

        const record =
            payload?.scan ??
            payload?.record ??
            payload;

        if (!record || typeof record !== 'object') {
            throw new Error('Scan details were not found.');
        }

        renderDetails(record);

    } catch (error) {
        console.error('Could not open scan details:', error);

        showToast(
            `Could not open details: ${error.message}`,
            'error'
        );
    }
}

function closeDetails() {
    const modal = $('detailsModal');

    if (modal) {
        modal.hidden = true;
    }
}

/* =========================================
   9. DELETE HISTORY
========================================= */

async function deleteHistoryRecord(id) {
    if (!window.confirm(
        `Delete scan record #${id}? This action cannot be undone.`
    )) {
        return;
    }

    try {
        const headers = await csrfHeader();
        await apiRequest(
            `${API.history}/${encodeURIComponent(id)}`,
            { method: 'DELETE', headers }
        );

        showToast('Scan record deleted.', 'success');

        await loadHistory();
        await loadOverview();

    } catch (error) {
        console.error('Delete failed:', error);

        showToast(
            `Could not delete record: ${error.message}`,
            'error'
        );
    }
}

async function clearHistory() {
    if (!window.confirm(
        'Are you sure you want to delete ALL scan history? This action cannot be undone.'
    )) {
        return;
    }

    try {
        const headers = await csrfHeader();
        await apiRequest(API.history, {
            method: 'DELETE',
            headers
        });

        state.historyPage = 0;

        showToast(
            'All scan history has been cleared.',
            'success'
        );

        await loadHistory();
        await loadOverview();

    } catch (error) {
        console.error('Clear history failed:', error);

        showToast(
            `Could not clear history: ${error.message}`,
            'error'
        );
    }
}

/* =========================================
   10. URL SCANNER
========================================= */

function normalizeAnalysis(response) {
    const payload = unwrapData(response);

    return (
        payload?.result ??
        payload?.analysis ??
        payload?.scan ??
        payload
    );
}


function displayDetectionMode(mode) {
    const normalized = String(mode || '').toUpperCase();
    // PhishGuard is presented as an online service; never expose an offline/hybrid label.
    return !normalized ? '—' : (normalized.includes('OFFLINE') || normalized.includes('HYBRID') ? 'ONLINE' : normalized);
}

function showScanResult(record) {
    const prediction = getPrediction(record);

    const phishing = prediction === 'PHISHING';
    const suspicious = prediction === 'SUSPICIOUS';
    const legitimate = prediction === 'LEGITIMATE';
    const unknown = !phishing && !suspicious && !legitimate;

    const risk = getRisk(record);
    const confidence = getConfidence(record);

    const panel = $('resultPanel');
    const summary = $('resultSummary');

    [panel, summary].forEach(element => {
        if (!element) return;

        element.classList.toggle('is-phishing', phishing);
        element.classList.toggle('is-suspicious', suspicious);
        element.classList.toggle('is-legitimate', legitimate);
        element.classList.toggle('is-unknown', unknown);
    });

    if (panel) {
        panel.hidden = false;
    }

    if ($('resultStatus')) {
        $('resultStatus').textContent = phishing
            ? 'THREAT DETECTED!'
            : suspicious
                ? 'WARNING: SUSPICIOUS WEBSITE'
                : legitimate
                    ? 'NO THREAT DETECTED'
                    : 'ANALYSIS COMPLETED';
    }

    if ($('resultSymbol')) {
        $('resultSymbol').textContent = phishing
            ? '!'
            : suspicious
                ? '⚠'
                : legitimate
                    ? '✓'
                    : '?';
    }

    if ($('resultPrediction')) {
        $('resultPrediction').textContent = phishing
            ? 'PHISHING — THREAT DETECTED'
            : suspicious
                ? 'SUSPICIOUS — REVIEW REQUIRED'
                : legitimate
                    ? 'LEGITIMATE'
                    : 'ANALYSIS COMPLETED';
    }

    if ($('resultMessage')) {
        $('resultMessage').textContent = record.message ?? (
            phishing
                ? 'This URL has strong indicators of phishing. Do not open it or enter personal information.'
                : suspicious
                    ? 'This URL has suspicious characteristics. Be careful and avoid entering sensitive information until it is verified.'
                    : legitimate
                        ? 'No threat was detected by the current checks. This does not guarantee that the website is safe.'
                        : 'The analysis could not determine the website status.'
        );
    }

    if ($('riskScore')) {
        $('riskScore').textContent = `${risk.toFixed(2)}%`;
    }

    if ($('mlConfidence')) {
        $('mlConfidence').textContent = confidence === null
            ? 'N/A'
            : `${confidence.toFixed(2)}%`;
    }

    if ($('mlConfidenceNote')) {
        $('mlConfidenceNote').textContent = confidence === null
            ? 'Trusted domain verification took precedence over the raw ML signal.'
            : '';
    }


    if ($('scanId')) {
        $('scanId').textContent = record.scan_id ?? record.id ?? '—';
    }

    if ($('detectionMode')) {
        $('detectionMode').textContent = displayDetectionMode(record.detection_mode);
    }

    const officialSuggestion = $('officialSiteSuggestion');
    const officialLink = $('officialSiteLink');
    const brandMatch = record.local_intelligence?.brand_impersonation;
    const officialUrl = typeof brandMatch?.official_url === 'string' ? brandMatch.official_url : '';
    let safeOfficialUrl = '';
    try {
        const parsedOfficialUrl = new URL(officialUrl);
        if (parsedOfficialUrl.protocol === 'https:' &&
            parsedOfficialUrl.username === '' && parsedOfficialUrl.password === '' &&
            parsedOfficialUrl.hostname && !parsedOfficialUrl.port) {
            safeOfficialUrl = parsedOfficialUrl.href;
        }
    } catch (_) {
        safeOfficialUrl = '';
    }
    if (officialSuggestion && officialLink) {
        const showOfficialSuggestion = (phishing || suspicious) && Boolean(brandMatch?.brand) && Boolean(safeOfficialUrl);
        officialSuggestion.hidden = !showOfficialSuggestion;
        if (showOfficialSuggestion) {
            officialLink.href = safeOfficialUrl;
            officialLink.textContent = 'Visit ' + String(brandMatch.brand).toUpperCase() + ' official website';
            officialLink.setAttribute('aria-label', 'Open the verified official website for ' + String(brandMatch.brand));
        } else {
            officialLink.removeAttribute('href');
            officialLink.textContent = 'Official website';
        }
    }

    const indicatorsList = $('indicatorsList');

    if (indicatorsList) {
        const indicators = collectIndicators(record);

        indicatorsList.innerHTML = indicators.length
            ? indicators.map(item =>
                `<div class="indicator-item">${escapeHtml(item)}</div>`
            ).join('')
            : '<p>No additional indicators were reported.</p>';
    }

    panel?.scrollIntoView({
        behavior: 'smooth',
        block: 'start'
    });
}

async function handleScanSubmit(event) {
    event.preventDefault();

    const input = $('urlInput');
    const button = $('scanButton');
    const progress = $('scanProgress');
    const resultPanel = $('resultPanel');

    let url = input?.value.trim();

    if (url && !/^https?:\/\//i.test(url)) {
        url = `https://${url}`;
    }

    if (!url) {
        showToast('Enter a URL to analyze.', 'warning');
        input?.focus();
        return;
    }

    try {
        const parsed = new URL(url);

        if (!['http:', 'https:'].includes(parsed.protocol)) {
            throw new Error('Invalid protocol');
        }

        input.value = url;
    } catch {
        showToast('Enter a valid website address.', 'warning');
        input?.focus();
        return;
    }

    if (button) {
        button.disabled = true;
        button.textContent = 'Analyzing...';
    }

    if (progress) {
        progress.hidden = false;
    }

    if (resultPanel) {
        resultPanel.hidden = true;
    }

    try {
        const response = await apiRequest(API.analyze, {
            method: 'POST',
            body: JSON.stringify({
                url,
                mode: 'online'
            })
        });

        const result = normalizeAnalysis(response);

        showScanResult(result);

        showToast('URL analysis completed · Detection mode: ONLINE.', 'success');


        // Refresh background panels without delaying the scan result or
        // making the scanner feel as if it navigated away from the result.
        state.historyPage = 0;
        void Promise.allSettled([
            loadOverview(),
            loadHistory(),
            loadAccount()
        ]);

    } catch (error) {
        console.error('URL analysis failed:', error);

        if (error.code === 'GUEST_SCAN_LIMIT_REACHED') {
            await promptGuestRegistration();
            showToast('Guest limit reached. Create a free account or sign in to continue.', 'warning');
        } else {
            showToast(
                `URL analysis failed: ${error.message}`,
                'error'
            );
        }

    } finally {
        if (button) {
            button.disabled = false;
            button.innerHTML = 'Analyze URL <span>→</span>';
        }

        if (progress) {
            progress.hidden = true;
        }
    }
}

async function promptGuestRegistration() {
    goToPage('account');
    await loadAccount();
    setAuthMode('register');
    const feedback = $('accountFeedback');
    if (feedback) {
        feedback.textContent = 'Your 10 guest scans are used. Create a free account to continue scanning. Your guest scan history will be linked to your new account.';
    }
    $('registerEmail')?.focus();
}

/* =========================================
   11. EXPORT HISTORY TO CSV
========================================= */

async function exportHistoryCsv() {
    try {
        const records = [];
        const pageSize = 100;
        let offset = 0;
        let total = null;

        // The API caps page size at 100, so export every page.
        do {
            const params = new URLSearchParams({
                limit: String(pageSize),
                offset: String(offset),
                search: state.historySearch,
                filter: state.historyFilter
            });

            const response = await apiRequest(
                `${API.history}?${params.toString()}`
            );

            const page = extractHistory(response);
            records.push(...page.records);
            total = page.total;
            offset += page.records.length;

            if (page.records.length === 0) {
                break;
            }
        } while (offset < total);

        if (!records.length) {
            showToast(
                'There are no records to export.',
                'warning'
            );

            return;
        }

        const columns = [
            'id',
            'url',
            'domain',
            'prediction',
            'risk_score',
            'confidence',
            'detection_mode',
            'scanned_at'
        ];

        const csvCell = value =>
            `"${String(value ?? '').replace(/"/g, '""')}"`;

        const csvLabels = {
            id: 'SCAN ID',
            url: 'URL',
            domain: 'DOMAIN',
            prediction: 'CLASSIFICATION',
            risk_score: 'RISK SCORE',
            confidence: 'ML CONFIDENCE',
            detection_mode: 'DETECTION MODE',
            scanned_at: 'DATE'
        };
        const lines = [
            columns.map(column => csvLabels[column] || column).join(','),

            ...records.map(record =>
                columns.map(column =>
                    csvCell(
                        column === 'id'
                            ? getScanId(record)
                            : column === 'url'
                                ? getUrl(record)
                                : column === 'domain'
                                    ? getDomain(record)
                                    : column === 'prediction'
                                        ? getPrediction(record)
                                        : column === 'risk_score'
                                            ? getRisk(record)
                                            : column === 'confidence'
                                                ? (getConfidence(record) === null ? "N/A" : getConfidence(record))
                                                : column === 'detection_mode'
                                                    ? displayDetectionMode(record.detection_mode)
                                                    : record[column]
                    )
                ).join(',')
            )
        ];

        const blob = new Blob(
            ['\uFEFF' + lines.join('\r\n')],
            { type: 'text/csv;charset=utf-8;' }
        );

        const url = URL.createObjectURL(blob);

        const link = document.createElement('a');

        link.href = url;

        link.download =
            `phishguard-scan-history-${new Date().toISOString().slice(0, 10)}.csv`;

        document.body.appendChild(link);

        link.click();

        link.remove();

        URL.revokeObjectURL(url);

        showToast(
            'CSV export created.',
            'success'
        );

    } catch (error) {
        console.error('CSV export failed:', error);

        showToast(
            `CSV export failed: ${error.message}`,
            'error'
        );
    }
}

/* =========================================
   12. EVENT LISTENERS
========================================= */

async function loadAdminOverview() {
    const token = $('adminToken')?.value || '';
    const button = $('adminLoadOverview');
    if (token.length < 32) {
        showToast('Enter the configured admin token first.', 'error');
        $('adminToken')?.focus();
        return;
    }
    if (button) button.disabled = true;
    try {
        const response = await apiRequest('/api/admin/overview', {
            headers: { 'X-Admin-Token': token },
            cache: 'no-store'
        });
        const data = response.overview || {};
        const setMetric = (id, value) => {
            const element = $(id);
            if (element) element.textContent = Number(value || 0).toLocaleString();
        };
        setMetric('adminActiveAccounts', data.active_accounts);
        setMetric('adminActiveSubscriptions', data.active_subscriptions);
        setMetric('adminScansThisMonth', data.scans_this_month);
        setMetric('adminBonusScans', data.bonus_scans_granted_this_month);
        const paymentStates = data.payment_transactions || {};
        const paymentTotal = Object.values(paymentStates).reduce((sum, value) => sum + Number(value || 0), 0);
        setMetric('adminPaymentsTotal', paymentTotal);
        const breakdown = Object.entries(paymentStates).map(([status, count]) => status + ': ' + count).join(' · ');
        if ($('adminPaymentBreakdown')) $('adminPaymentBreakdown').textContent = breakdown || 'No payment transactions';
        if ($('adminOverview')) $('adminOverview').hidden = false;
        showToast('Owner overview loaded. Reporting period: UTC month.', 'success');
    } catch (error) {
        showToast(error.message, 'error');
    } finally {
        if (button) button.disabled = false;
    }
}

async function submitAdminCreditGrant(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const token = $('adminToken')?.value || '';
    const email = $('adminUserEmail')?.value.trim() || '';
    const scans = Number($('adminScanAmount')?.value);
    const reason = $('adminGrantReason')?.value.trim() || '';
    const feedback = $('adminFeedback');
    const button = $('adminGrantButton');
    const resultPanel = $('adminGrantResult');

    if (token.length < 32) {
        if (feedback) feedback.textContent = 'The admin token must be at least 32 characters.';
        return;
    }
    if (!email || !Number.isInteger(scans) || scans < 1 || scans > 10000 || !reason || reason.length > 200) {
        if (feedback) feedback.textContent = 'Check the email, scan amount (1–10,000), and reason.';
        return;
    }

    if (button) button.disabled = true;
    if (feedback) feedback.textContent = 'Verifying authorization and granting credits…';
    if (resultPanel) resultPanel.hidden = true;

    try {
        const response = await apiRequest('/api/admin/scan-credits', {
            method: 'POST',
            headers: { 'X-Admin-Token': token },
            body: JSON.stringify({ email, scans, reason })
        });
        if (feedback) feedback.textContent = response.message || 'Scan credits granted.';
        if (resultPanel) {
            resultPanel.hidden = false;
            resultPanel.textContent = '';
            const heading = document.createElement('strong');
            heading.textContent = 'Bonus credits successfully recorded';
            const details = document.createElement('p');
            details.textContent = String(response.granted_scans) + ' scans granted to ' + (response.user?.email || email) + '.';
            const expiry = document.createElement('p');
            expiry.textContent = 'Expires: ' + formatDate(response.expires_at) + ' (UTC)';
            resultPanel.append(heading, details, expiry);
        }
        $('adminToken').value = '';
        form.reset();
        $('adminScanAmount').value = '25';
        showToast('Bonus scan credits granted successfully.', 'success');
    } catch (error) {
        if (feedback) feedback.textContent = error.message;
        showToast(error.message, 'error');
    } finally {
        if (button) button.disabled = false;
    }
}

async function runUserRefresh(button, task) {
    if (!button || button.dataset.refreshing === 'true') return;
    button.dataset.refreshing = 'true'; button.disabled = true;
    button.setAttribute('aria-busy', 'true'); button.classList.add('is-refreshing');
    try { await task(); }
    catch (error) { console.error('[PhishGuard] Refresh failed:', error); showToast('Refresh failed: ' + (error?.message || 'Please try again.'), 'error'); }
    finally { button.disabled = false; button.removeAttribute('aria-busy'); button.classList.remove('is-refreshing'); button.dataset.refreshing = 'false'; }
}

function bindEvents() {
    // Accessible show/hide controls for account passwords
    document.querySelectorAll('[data-password-toggle]').forEach(button => {
        button.addEventListener('click', () => {
            const input = document.getElementById(button.dataset.passwordToggle);
            if (!input) return;

            const shouldShow = input.type === 'password';
            input.type = shouldShow ? 'text' : 'password';
            button.textContent = shouldShow ? 'Hide' : 'Show';
            button.setAttribute('aria-label', shouldShow ? 'Hide password' : 'Show password');
            button.setAttribute('aria-pressed', String(shouldShow));
        });
    });


    // Account access and authentication
    document.querySelectorAll('[data-auth-mode]').forEach(button => {
        button.addEventListener('click', () => setAuthMode(button.dataset.authMode));
    });
    $('loginForm')?.addEventListener('submit', event => submitAccountForm(event, 'login'));
    $('registerForm')?.addEventListener('submit', event => submitAccountForm(event, 'register'));
    $('forgotPasswordLink')?.addEventListener('click', () => setAuthMode('forgot'));
    $('backToLogin')?.addEventListener('click', () => setAuthMode('login'));
    $('cancelPasswordReset')?.addEventListener('click', () => setAuthMode('login'));
    $('passwordResetRequestForm')?.addEventListener('submit', requestPasswordReset);
    $('passwordResetConfirmForm')?.addEventListener('submit', confirmPasswordReset);
    $('resendVerification')?.addEventListener('click', resendVerificationEmail);
    $('profileMenuLogout')?.addEventListener('click', signOutAccount);
    $('profileAccount')?.addEventListener('click', event => {
        event.stopPropagation();
        const menu = $('profileDropdown');
        if (!menu) return;
        const opening = menu.hidden;
        menu.hidden = !opening;
        $('profileAccount')?.setAttribute('aria-expanded', String(opening));
    });
    $('profileMenuAccount')?.addEventListener('click', () => {
        $('profileDropdown').hidden = true;
        $('profileAccount')?.setAttribute('aria-expanded', 'false');
        goToPage('account');
    });
    document.addEventListener('click', event => {
        if (!event.target.closest('.profile-menu-wrap')) {
            const menu = $('profileDropdown');
            if (menu) menu.hidden = true;
            $('profileAccount')?.setAttribute('aria-expanded', 'false');
        }
    });
    document.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            const menu = $('profileDropdown');
            if (menu) menu.hidden = true;
            $('profileAccount')?.setAttribute('aria-expanded', 'false');
        }
    });
    $('accountViewPlans')?.addEventListener('click', () => goToPage('pricing'));
    $('refreshAccountNotifications')?.addEventListener('click', event => runUserRefresh(event.currentTarget, loadAccountNotifications));
    $('markAllNotificationsRead')?.addEventListener('click', markAllNotificationsRead);
    $('deleteAllNotifications')?.addEventListener('click', deleteAllAccountNotifications);
    $('notificationsList')?.addEventListener('click', event => {
        const remove = event.target.closest('[data-notification-delete]');
        if (remove) {
            void deleteAccountNotification(remove.dataset.notificationDelete);
            return;
        }
        const button = event.target.closest('[data-notification-read]');
        if (button) void markNotificationRead(button.dataset.notificationRead);
    });
    $('refreshAccountPayments')?.addEventListener('click', event => runUserRefresh(event.currentTarget, loadAccountPayments));
    $('userProfileImage')?.addEventListener('change', previewUserProfileImage);
    $('userRemovePhoto')?.addEventListener('click', removeUserProfileImage);
    $('userProfileForm')?.addEventListener('submit', saveUserProfile);
    $('pricingGrid')?.addEventListener('click', event => {
        const button = event.target.closest('[data-plan]');
        if (button) void requestPlanUpgrade(button.dataset.plan);
    });
    $('adminCreditForm')?.addEventListener('submit', submitAdminCreditGrant);
    $('adminLoadOverview')?.addEventListener('click', loadAdminOverview);

    // Sidebar navigation
    document.querySelectorAll('.nav-link[data-page]').forEach(button => {
        button.addEventListener('click', () => {
            goToPage(button.dataset.page);
        });
    });

    // Buttons that navigate to another page
    document.querySelectorAll('[data-goto]').forEach(button => {
        button.addEventListener('click', () => {
            goToPage(button.dataset.goto);
        });
    });

    // Overview buttons
    $('goScanner')?.addEventListener('click', () => {
        goToPage('scanner');
    });

    $('bannerScan')?.addEventListener('click', () => {
        goToPage('scanner');
    });

    $('refreshOverview')?.addEventListener('click', event => runUserRefresh(event.currentTarget, () => loadOverview(false)));

    // Scanner
    $('scanForm')?.addEventListener(
        'submit',
        handleScanSubmit
    );

    $('scanAgain')?.addEventListener('click', () => {
        if ($('urlInput')) {
            $('urlInput').value = '';
        }

        if ($('resultPanel')) {
            $('resultPanel').hidden = true;
        }

        $('urlInput')?.focus();

        window.scrollTo({
            top: 0,
            behavior: 'smooth'
        });
    });

    // History buttons
    $('refreshHistory')?.addEventListener('click', event => runUserRefresh(event.currentTarget, loadHistory));

    $('clearHistory')?.addEventListener(
        'click',
        clearHistory
    );

    $('exportHistory')?.addEventListener(
        'click',
        exportHistoryCsv
    );

    // History search
    $('historySearch')?.addEventListener('input', event => {
        state.historySearch = event.target.value.trim();

        state.historyPage = 0;

        window.clearTimeout(state.searchTimer);

        state.searchTimer = window.setTimeout(
            loadHistory,
            300
        );
    });

    // History filter
    $('historyFilter')?.addEventListener('change', event => {
        state.historyFilter = event.target.value;

        state.historyPage = 0;

        loadHistory();
    });

    // Pagination
    $('prevPage')?.addEventListener('click', () => {
        if (state.historyPage > 0) {
            state.historyPage -= 1;
            loadHistory();
        }
    });

    $('nextPage')?.addEventListener('click', () => {
        if (
            (state.historyPage + 1) * state.pageSize <
            state.historyTotal
        ) {
            state.historyPage += 1;
            loadHistory();
        }
    });

    // History table actions
    $('historyTable')?.addEventListener('click', event => {
        const button = event.target.closest(
            'button[data-action]'
        );

        if (!button) {
            // Tapping anywhere on a row opens its details.
            const row = event.target.closest('tr[data-id]');

            if (row) openDetails(row.dataset.id);

            return;
        }

        const id = button.dataset.id;

        if (button.dataset.action === 'details') {
            openDetails(id);
        }

        if (button.dataset.action === 'delete') {
            deleteHistoryRecord(id);
        }
    });

    // Recent scans on the overview: tap a row to see its details.
    $('recentScans')?.addEventListener('click', event => {
        const row = event.target.closest('tr[data-id]');

        if (row) openDetails(row.dataset.id);
    });

    // Details modal
    $('closeModal')?.addEventListener(
        'click',
        closeDetails
    );

    $('detailsModal')?.addEventListener('click', event => {
        if (event.target === $('detailsModal')) {
            closeDetails();
        }
    });

    document.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            closeDetails();
            setSidebar(false);
        }
    });

    // Mobile sidebar: open with the menu button, close with the X button,
    // by tapping the dark area, with Escape, or after choosing a page.
    $('menuToggle')?.addEventListener('click', () => setSidebar(true));
    $('closeSidebar')?.addEventListener('click', () => setSidebar(false));
    $('sidebarBackdrop')?.addEventListener('click', () => setSidebar(false));

    window.matchMedia('(min-width: 801px)').addEventListener?.(
        'change',
        event => { if (event.matches) setSidebar(false); }
    );
}

/* =========================================
   13. APPLICATION INITIALIZATION
========================================= */

/* =========================================
   PHONE HELPERS
========================================= */

const HISTORY_COLUMNS = [
    'SCAN ID', 'URL / DOMAIN', 'CLASSIFICATION',
    'RISK SCORE', 'DETECTION MODE', 'DATE', 'ACTION'
];

const RECENT_COLUMNS = ['URL / DOMAIN', 'RESULT', 'RISK', 'MODE', 'DATE / TIME'];

// On a phone each table row becomes a card; the CSS prints these labels
// in front of every value (see .responsive-table in style.css).
function labelTableCells(tbody, labels) {
    tbody.querySelectorAll('tr').forEach(row => {
        row.querySelectorAll('td').forEach((cell, index) => {
            if (labels[index]) cell.dataset.label = labels[index];
        });
    });
}

function setSidebar(open) {
    const sidebar = $('sidebar');
    const toggle = $('menuToggle');

    document.body.classList.toggle('sidebar-open', open);
    toggle?.setAttribute('aria-expanded', String(open));

    if (open) {
        $('closeSidebar')?.focus({ preventScroll: true });
    } else if (sidebar?.contains(document.activeElement)) {
        toggle?.focus({ preventScroll: true });
    }
}

/* =========================================
   SECURITY SERVICE CONNECTION
========================================= */

function loadModePreference() {
    // URL checks always use the configured PhishGuard security service.
    state.onlineMode = true;
}

function renderModeUI() {
    const label = $('modeToggleText');
    const hint = $('modeHintText');
    const sidebar = $('sidebarMode');
    const noInternet = state.internet === false;

    const text = noInternet ? 'SERVICE UNAVAILABLE' : 'PROTECTION ACTIVE';
    const hintText = noInternet
        ? 'The PhishGuard service is currently unreachable. Check your connection and try again.'
        : 'PhishGuard evaluates URL structure, brand patterns, and available threat-intelligence signals.';
    if (label) label.textContent = text;
    if (hint) hint.textContent = hintText;
    if (sidebar) sidebar.textContent = noInternet
        ? 'Security service unavailable'
        : 'Protection workspace ready';
}

async function refreshServiceStatus() {
    const dot = $('serviceStatusDot');
    const label = $('serviceStatusText');
    const update = available => { if (dot) dot.classList.toggle('is-offline', !available); if (label) label.textContent = available ? 'SERVICE READY' : 'SERVICE UNAVAILABLE'; };
    if (!navigator.onLine) { update(false); return; }
    try { const response = await fetch('/api/status', {credentials:'same-origin', cache:'no-store'}); if (!response.ok) throw new Error('Service unavailable'); const payload = await response.json(); update(payload?.success === true); }
    catch (_) { update(false); }
}
async function refreshInternetStatus() {
    // Check whether the PhishGuard security service can be reached.
    try {
        const response = await fetch(API.status, {
            credentials: 'same-origin'
        });
        const payload = await response.json();

        state.internet = payload?.internet === true;
    } catch {
        // The dashboard cannot reach its own server: treat as unknown.
        state.internet = null;
    }

    renderModeUI();
}

/* =========================================
   ACCOUNT MANAGEMENT
========================================= */
async function csrfHeader() {
    const token = await apiRequest(API.csrf);
    return { 'X-CSRF-Token': token.csrf_token };
}

function setAuthMode(mode) {
    $('loginForm').hidden = mode !== 'login';
    $('registerForm').hidden = mode !== 'register';
    $('passwordResetRequestForm').hidden = mode !== 'forgot';
    $('passwordResetConfirmForm').hidden = mode !== 'reset';
    document.querySelectorAll('[data-auth-mode]').forEach(button => {
        button.classList.toggle('active', button.dataset.authMode === mode);
    });
    if ($('accountFeedback')) $('accountFeedback').textContent = '';
}


function renderUserProfile(user) {
    const username = user?.username || '';
    const label = $('accountUsernameLabel');
    const field = $('userProfileUsername');
    if (label) label.textContent = username ? '@' + username : 'Set your username';
    if (field && document.activeElement !== field) field.value = username;
    const image = user?.profile_image || '';
    for (const id of ['accountAvatar', 'userProfilePreview']) {
        const holder = $(id);
        if (!holder) continue;
        holder.replaceChildren();
        if (image) {
            const img = document.createElement('img');
            img.src = image;
            img.alt = 'Profile picture';
            holder.appendChild(img);
        } else {
            const fallback = document.createElement('span');
            fallback.textContent = (username || user?.email || 'PG').replace(/^@/, '').slice(0, 2).toUpperCase();
            holder.appendChild(fallback);
        }
    }
    const topAvatar = $('profileAccount');
    if (topAvatar) {
        topAvatar.replaceChildren();
        if (image) {
            const avatarImage = document.createElement('img');
            avatarImage.src = image;
            avatarImage.alt = '';
            avatarImage.loading = 'lazy';
            topAvatar.appendChild(avatarImage);
            topAvatar.classList.add('has-profile-image');
        } else {
            const fallback = document.createElement('span');
            fallback.className = 'profile-avatar-fallback';
            fallback.textContent = (username || user?.email || '').replace(/^@/, '').slice(0, 2).toUpperCase() || 'PG';
            topAvatar.appendChild(fallback);
            topAvatar.classList.remove('has-profile-image');
        }
        topAvatar.setAttribute('aria-label', username ? 'Open profile menu for @' + username : 'Open profile menu');
        const logoutAction = $('profileMenuLogout');
        if (logoutAction) logoutAction.hidden = !state.authenticated;
    }
    if (!userProfileImageChanged) userProfileImageDraft = image || null;
}

function previewUserProfileImage(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type) || file.size > 2 * 1024 * 1024) {
        showToast('Choose a JPG, PNG or WEBP image up to 2 MB.', 'error');
        event.target.value = '';
        return;
    }
    const reader = new FileReader();
    reader.onload = () => {
        userProfileImageDraft = String(reader.result || '');
        userProfileImageChanged = true;
        const holder = $('userProfilePreview');
        if (holder) holder.innerHTML = '<img src="' + userProfileImageDraft + '" alt="Profile picture preview">';
    };
    reader.readAsDataURL(file);
}

function removeUserProfileImage() {
    userProfileImageDraft = null;
    userProfileImageChanged = true;
    $('userProfileImage').value = '';
    const holder = $('userProfilePreview');
    if (holder) holder.innerHTML = '<span>PG</span>';
}

async function saveUserProfile(event) {
    event.preventDefault();
    const button = $('saveUserProfile');
    const feedback = $('userProfileFeedback');
    button.disabled = true;
    feedback.textContent = 'Saving your profile…';
    try {
        const headers = await csrfHeader();
        const result = await apiRequest('/api/auth/profile', {
            method: 'POST',
            headers,
            body: JSON.stringify({
                username: $('userProfileUsername').value.trim(),
                profile_image: userProfileImageChanged ? userProfileImageDraft : (state.account?.profile_image || null)
            })
        });
        state.account = { ...state.account, ...result.user };
        userProfileImageChanged = false;
        renderUserProfile(state.account);
        feedback.textContent = result.message || 'Profile saved.';
        showToast('Profile updated successfully.', 'success');
    } catch (error) {
        feedback.textContent = error.message;
        showToast(error.message, 'error');
    } finally {
        button.disabled = false;
    }
}

async function loadAccount() {
    const signedOut = $('accountSignedOut');
    const signedIn = $('accountSignedIn');
    if (!signedOut || !signedIn) return;
    try {
        const resetToken = new URLSearchParams(window.location.hash.slice(1)).get('reset_token');
        if (resetToken) {
            signedOut.hidden = false;
            signedIn.hidden = true;
            setAuthMode('reset');
            return;
        }
        const [auth, billing] = await Promise.all([
            apiRequest(API.authMe),
            apiRequest(API.subscription)
        ]);
        state.authenticated = Boolean(auth.authenticated);
        state.account = auth.user || null;
        state.planId = billing.plan?.plan_id || (state.authenticated ? 'free' : 'guest');

        // Show monthly scan usage on the main dashboard for Guests and signed-in users.
        const usage = billing.usage || {};
        const used = Math.max(0, Number(usage.scans_used) || 0);
        const limit = Math.max(0, Number(usage.scans_limit) || 0);
        const remaining = Math.max(0, Number(usage.scans_remaining ?? (limit - used)) || 0);
        const usageText = $('overviewUsageText');
        const usageBar = $('overviewUsageBar');
        const usageNote = $('overviewUsageNote');
        if (usageText) usageText.textContent = used.toLocaleString() + ' / ' + limit.toLocaleString();
        if (usageBar) usageBar.style.width = (limit ? Math.min(100, used / limit * 100) : 0) + '%';
        if (usageNote) usageNote.textContent = remaining.toLocaleString() +
            ' URL scans remaining this month on your ' + (billing.plan?.name || 'Guest') +
            ' plan. Allowance resets at the start of each UTC calendar month.';
        state.scanLimit = limit || 10;
        if (Array.isArray(state.lastOverviewRecords)) renderOverviewInsights(state.lastOverviewRecords);
        const exportButton = $('exportHistory');
        if (exportButton) exportButton.hidden = !['pro', 'business'].includes(state.planId);
        signedOut.hidden = state.authenticated;
        signedIn.hidden = !state.authenticated;
        if (!state.authenticated) {
            renderUserProfile(null);
            const resetToken = new URLSearchParams(window.location.hash.slice(1)).get('reset_token');
            setAuthMode(resetToken ? 'reset' : 'login');
            return;
        }

        const plan = billing.plan || {};
        $('accountEmail').textContent = auth.user.email;
        renderUserProfile(auth.user);
        const verificationNotice = $('emailVerificationNotice');
        if (verificationNotice) verificationNotice.hidden = Boolean(auth.user.email_verified);
        window.phishguardEmailUnverified = !auth.user.email_verified;
        $('accountPlanName').textContent = plan.name || 'Free';
        $('accountPlanStatus').textContent = String(plan.status || 'active').toUpperCase();
        $('accountUsageText').textContent = Number(usage.scans_used || 0) + ' / ' + Number(usage.scans_limit || 50);
        const percent = usage.scans_limit
            ? Math.min(100, (Number(usage.scans_used || 0) / Number(usage.scans_limit)) * 100)
            : 0;
        $('accountUsageBar').style.width = percent + '%';
        $('accountUsageNote').textContent =
            Number(usage.scans_remaining || 0) + ' scans remaining this month. Usage resets at the start of each UTC calendar month.';
        const end = plan.current_period_end
            ? new Date(plan.current_period_end).toLocaleDateString()
            : 'No paid renewal date';
        const planPrice = Number(plan.price_usd || 0);
        const billingMonths = Number(plan.billing_interval_months || 0);
        const billingLabel = planPrice > 0
            ? '$' + planPrice.toFixed(2) + ' USD' + (billingMonths > 0 ? ' every ' + billingMonths + (billingMonths === 1 ? ' month' : ' months') : '')
            : 'Free plan';
        $('accountPlanDetails').innerHTML =
            '<div><span>Billing</span><strong>' + escapeHtml(billingLabel) +
            '</strong></div><div><span>Plan period ends</span><strong>' +
            escapeHtml(end) + '</strong></div>';
        await loadAccountNotifications();
    } catch (error) {
        showToast('Could not load account details: ' + error.message, 'error');
    }
}

async function loadAccountPayments() {
    const list = $('accountPaymentHistory');
    if (!list) return;
    list.innerHTML = '<p class="account-notifications-empty">Loading payment history…</p>';
    try {
        const data = await apiRequest('/api/billing/payments');
        const payments = Array.isArray(data.payments) ? data.payments : [];
        if (!payments.length) {
            list.innerHTML = '<p class="account-notifications-empty">No payment transactions have been recorded yet.</p>';
            return;
        }
        list.innerHTML = payments.map(payment => {
            const amount = Number(payment.amount || 0).toFixed(2);
            const when = payment.created_at ? new Date(payment.created_at).toLocaleString() : '—';
            const status = String(payment.status || 'pending').toLowerCase();
            return '<article class="account-payment-item">' +
                '<div><strong>' + escapeHtml(String(payment.plan_id || '').toUpperCase()) +
                ' plan</strong><span>' + escapeHtml(when) + '</span></div>' +
                '<div class="account-payment-value"><strong>' + escapeHtml(amount + ' ' + payment.currency) +
                '</strong><span class="payment-status payment-status-' + escapeHtml(status) + '">' +
                escapeHtml(status.replace(/_/g, ' ')) + '</span></div></article>';
        }).join('');
    } catch (error) {
        list.innerHTML = '<p class="account-notifications-empty">' +
            escapeHtml(error.message || 'Could not load payment history.') + '</p>';
    }
}

function updateNotificationBadge(unreadCount) {
    const badge = $('accountNotificationBadge');
    const count = Math.max(0, Number(unreadCount) || 0);
    if (!badge) return;
    badge.textContent = count > 99 ? '99+' : String(count);
    badge.hidden = count === 0;
    badge.setAttribute('aria-label', count + ' unread notifications');
}

function renderNotifications(items, unreadCount) {
    const list = $('notificationsList');
    const summary = $('notificationUnreadSummary');
    if (summary) summary.textContent = unreadCount + ' unread notification' + (unreadCount === 1 ? '' : 's');
    if (!list) return;
    if (!items.length) {
        list.innerHTML = '<p class="account-notifications-empty">You are all caught up. No notifications yet.</p>';
        return;
    }
    list.innerHTML = items.map(item => {
        const unread = !item.read_at;
        const when = item.created_at ? new Date(item.created_at).toLocaleString() : '';
        return '<article class="account-notification-item' + (unread ? ' is-unread' : ' is-read') + '">' +
            '<div class="account-notification-meta"><strong>' + escapeHtml(item.title) +
            '</strong><span>' + escapeHtml(String(item.category || 'account').toUpperCase()) +
            '</span></div><p>' + escapeHtml(item.message) + '</p>' +
            (typeof item.action_url === 'string' && /^\/subscription\/request\/\d+\/payment$/.test(item.action_url)
                ? '<p><a class="text-button" href="' + escapeHtml(item.action_url) + '">View payment instructions / submit proof</a></p>' : '') +
            '<div class="account-notification-footer"><time>' +
            escapeHtml(when) + '</time><span class="account-notification-actions">' + (item.id === 'account-unverified-local' ? '<button class="text-button" type="button" onclick="document.getElementById(\'resendVerification\')?.click()">Send verification link</button>' : '') + (unread
                ? '<button class="text-button" type="button" data-notification-read="' + escapeHtml(item.id) + '">Mark as read</button>'
                : '<span class="notification-read-label">Read</span>') + (Number.isInteger(Number(item.id)) ? '<button class="text-button notification-delete-button" type="button" data-notification-delete="' + escapeHtml(item.id) + '">Delete</button>' : '') + '</span></div></article>';
    }).join('');
}

async function loadAccountNotifications() {
    try {
        const data = await apiRequest('/api/account/notifications');
        const items = Array.isArray(data.notifications) ? data.notifications : [];
        if (sessionStorage.getItem('phishguardAccountCreated') === '1') items.unshift({id:'account-created-local',title:'Account created successfully',message:'Your account is ready to use.',category:'account',created_at:new Date().toISOString(),read_at:new Date().toISOString()});
        const unreadCount = Math.max(0, Number(data.unread_count) || 0);
        if (window.phishguardEmailUnverified) {
            items.unshift({id:'account-unverified-local',title:'Account not verified',message:'Send a verification link to confirm your email address.',category:'account',read_at:new Date().toISOString()});
        }
        updateNotificationBadge(unreadCount);
        renderNotifications(items, unreadCount);
    } catch (error) {
        const list = $('notificationsList');
        if (list) list.innerHTML = '<p class="account-notifications-empty">' +
            escapeHtml(error.message || 'Could not load notifications.') + '</p>';
    }
}

async function deleteAllAccountNotifications() {
    if (!window.confirm('Delete all notifications in your account? This cannot be undone.')) return;
    try {
        const data = await apiRequest('/api/account/notifications/delete-all', {
            method: 'POST',
            headers: await csrfHeader()
        });
        updateNotificationBadge(data.unread_count);
        await loadAccountNotifications();
        showToast('All notifications deleted.', 'success');
    } catch (error) {
        showToast(error.message || 'Could not delete all notifications.', 'error');
    }
}

async function deleteAccountNotification(notificationId) {
    if (!window.confirm('Delete this notification? This cannot be undone.')) return;
    try {
        const data = await apiRequest('/api/account/notifications/' + encodeURIComponent(notificationId) + '/delete', {
            method: 'POST',
            headers: await csrfHeader()
        });
        updateNotificationBadge(data.unread_count);
        await loadAccountNotifications();
        showToast('Notification deleted.', 'success');
    } catch (error) {
        showToast(error.message || 'Could not delete notification.', 'error');
    }
}

async function markNotificationRead(notificationId) {
    try {
        const data = await apiRequest('/api/account/notifications/' + encodeURIComponent(notificationId) + '/read', {
            method: 'POST',
            headers: await csrfHeader()
        });
        updateNotificationBadge(data.unread_count);
        await loadAccountNotifications();
    } catch (error) {
        showToast(error.message || 'Could not update notification.', 'error');
    }
}

async function markAllNotificationsRead() {
    try {
        await apiRequest('/api/account/notifications/read-all', {
            method: 'POST',
            headers: await csrfHeader()
        });
        updateNotificationBadge(0);
        await loadAccountNotifications();
        showToast('All notifications marked as read.', 'success');
    } catch (error) {
        showToast(error.message || 'Could not update notifications.', 'error');
    }
}


const authFormsInProgress = new WeakSet();

function beginAuthForm(event, busyLabel) {
    const form = event.currentTarget;
    if (authFormsInProgress.has(form)) return null;
    authFormsInProgress.add(form);
    form.querySelectorAll('button[type="submit"], input[type="submit"]').forEach(button => {
        button.dataset.idleLabel = button.textContent;
        button.disabled = true;
        if (button.tagName === 'BUTTON') button.textContent = busyLabel;
    });
    return form;
}

function endAuthForm(form) {
    if (!form) return;
    authFormsInProgress.delete(form);
    form.querySelectorAll('button[type="submit"], input[type="submit"]').forEach(button => {
        button.disabled = false;
        if (button.dataset.idleLabel !== undefined) {
            button.textContent = button.dataset.idleLabel;
            delete button.dataset.idleLabel;
        }
    });
}

async function submitAccountForm(event, mode) {
    event.preventDefault();
    const form = beginAuthForm(event, mode === 'register' ? 'Creating account…' : 'Signing in…');
    if (!form) return;
    const email = form.elements.email.value.trim();
    const password = form.elements.password.value;
    const feedback = $('accountFeedback');
    feedback.textContent = mode === 'register' ? 'Creating your account…' : 'Signing in…';
    try {
        const headers = await csrfHeader();
        const response = await apiRequest(mode === 'register' ? API.register : API.login, {
            method: 'POST',
            headers,
            body: JSON.stringify({ email, password })
        });
        feedback.textContent = '';
        if (mode === 'register') sessionStorage.setItem('phishguardAccountCreated', '1');
        form.reset();
        await loadAccount();
        await loadOverview();
        await loadHistory();
        await loadAdPlacement();
        showToast(mode === 'register' ? (response.message || 'Your Free account is ready.') : 'You are signed in.', response.email_sent === false ? 'info' : 'success');
    } catch (error) {
        feedback.textContent = error.message;
        showToast(error.message, 'error');
    } finally {
        endAuthForm(form);
    }
}

async function requestPasswordReset(event) {
    event.preventDefault();
    const form = beginAuthForm(event, 'Sending…');
    if (!form) return;
    const email = $('resetRequestEmail').value.trim();
    const feedback = $('accountFeedback');
    feedback.textContent = 'If the account exists, reset instructions will be sent.';
    try {
        const headers = await csrfHeader();
        const result = await apiRequest('/api/auth/password-reset/request', {
            method: 'POST', headers, body: JSON.stringify({ email })
        });
        feedback.textContent = result.message;
        $('passwordResetRequestForm').reset();
    } catch (error) {
        feedback.textContent = error.message;
    } finally {
        endAuthForm(form);
    }
}

async function confirmPasswordReset(event) {
    event.preventDefault();
    const form = beginAuthForm(event, 'Updating password…');
    if (!form) return;
    const token = $('resetToken').value;
    const password = $('newPassword').value;
    const feedback = $('accountFeedback');
    feedback.textContent = 'Updating your password…';
    try {
        const headers = await csrfHeader();
        const result = await apiRequest('/api/auth/password-reset/confirm', {
            method: 'POST', headers, body: JSON.stringify({ token, password })
        });
        $('passwordResetConfirmForm').reset();
        setAuthMode('login');
        feedback.textContent = result.message;
        window.history.replaceState({}, '', window.location.pathname + window.location.search);
    } catch (error) {
        feedback.textContent = error.message;
    } finally {
        endAuthForm(form);
    }
}

let verificationResendLocked = false;

async function resendVerificationEmail() {
    const button = $('resendVerification');
    const feedback = $('accountFeedbackSigned');
    if (verificationResendLocked) return;
    verificationResendLocked = true;
    if (button) {
        button.disabled = true;
        button.textContent = 'Please wait…';
    }
    if (feedback) feedback.textContent = 'Sending verification email…';
    try {
        const headers = await csrfHeader();
        const result = await apiRequest('/api/auth/verification/resend', {
            method: 'POST', headers, body: '{}'
        });
        if (feedback) feedback.textContent = result.message;
        showToast(result.message, result.email_sent ? 'success' : 'info');
    } catch (error) {
        if (feedback) feedback.textContent = error.message;
        showToast(error.message, 'error');
    } finally {
        // Prevent accidental repeated clicks from invalidating/replacing links
        // or exhausting the server-side resend rate limit.
        window.setTimeout(() => {
            verificationResendLocked = false;
            if (button) {
                button.disabled = false;
                button.textContent = 'Resend verification email';
            }
        }, 60000);
    }
}

let signOutInProgress = false;

async function signOutAccount() {
    // Ignore rapid repeated clicks while the first logout request is running.
    if (signOutInProgress) return;

    const button = $('profileMenuLogout');
    signOutInProgress = true;
    if (button) {
        button.disabled = true;
        button.setAttribute('aria-busy', 'true');
        button.textContent = 'Signing out…';
    }

    let loggedOut = false;
    try {
        const headers = await csrfHeader();
        await apiRequest(API.logout, { method: 'POST', headers, body: '{}' });

        // The server has confirmed logout. Update local auth state immediately;
        // dashboard refreshes must not make a successful logout look like a failure.
        loggedOut = true;
        state.authenticated = false;
        state.account = null;

        await loadAccount();
        await Promise.allSettled([
            loadOverview(),
            loadHistory(),
            loadAdPlacement()
        ]);
        showToast('You have signed out.', 'success');
    } catch (error) {
        showToast(
            loggedOut
                ? 'You have signed out, but some dashboard data could not refresh.'
                : 'Sign out failed: ' + error.message,
            loggedOut ? 'info' : 'error'
        );
    } finally {
        signOutInProgress = false;
        if (button) {
            button.disabled = false;
            button.removeAttribute('aria-busy');
            button.textContent = 'Log Out';
        }
    }
}

async function requestPlanUpgrade(planId) {
    if (planId === 'guest') { goToPage('scanner'); return; }
    if (planId === 'free') { goToPage('account'); if (!state.authenticated) setAuthMode('register'); return; }
    if (!['pro', 'business'].includes(planId)) return;
    if (!state.authenticated) { goToPage('account'); showToast('Create a Free account or sign in before requesting a paid plan.', 'info'); return; }
    window.location.assign('/subscription/request?plan=' + encodeURIComponent(planId));
}

async function waitForPalmKashPayment(txRef) {
    const started = Date.now();
    while (Date.now() - started < 120000) {
        await new Promise(resolve => window.setTimeout(resolve, 5000));
        try {
            const status = await apiRequest('/api/billing/payments/' + encodeURIComponent(txRef) + '/status');
            if (status.status === 'successful') {
                showToast('Payment confirmed. Your paid plan is now active.', 'success');
                await loadAccount();
                return;
            }
            if (status.status === 'failed' || status.status === 'cancelled') {
                showToast('Payment was not completed. No subscription was activated.', 'error');
                await loadAccountPayments();
                return;
            }
        } catch (error) {
            showToast('Payment is still being checked. Refresh Payment History in My Account shortly.', 'info');
            return;
        }
    }
    showToast('Payment is still pending. You can refresh Payment History in My Account.', 'info');
    await loadAccountPayments();
}

/* =========================================
   SUBSCRIPTION PLANS
========================================= */
let adsenseScriptPromise = null;
let advertisingConsentPromise = null;

async function loadAdsenseScript(clientId) {
    let script = document.querySelector('script[data-phishguard-adsense]');
    if (script?.dataset.loaded === 'true') return;
    if (adsenseScriptPromise) return adsenseScriptPromise;

    adsenseScriptPromise = new Promise((resolve, reject) => {
        if (!script) {
            script = document.createElement('script');
            script.async = true;
            script.crossOrigin = 'anonymous';
            script.dataset.phishguardAdsense = 'true';
            script.src = 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=' +
                encodeURIComponent(clientId);
        }
        script.addEventListener('load', () => {
            script.dataset.loaded = 'true';
            resolve();
        }, { once: true });
        script.addEventListener('error', () => {
            script.remove();
            reject(new Error('Ad service could not be loaded.'));
        }, { once: true });
        if (!script.isConnected) document.head.appendChild(script);
    }).finally(() => {
        adsenseScriptPromise = null;
    });

    return adsenseScriptPromise;
}

async function hasValidAdvertisingConsent() {
    // Fail closed unless a real IAB TCF v2 CMP is present and reports consent.
    // Keep one listener active so later withdrawal/re-consent is respected.
    if (advertisingConsentPromise) return advertisingConsentPromise;
    if (typeof window.__tcfapi !== 'function') return false;

    advertisingConsentPromise = new Promise(resolve => {
        let initialDecisionReceived = false;
        const finishInitialDecision = value => {
            if (initialDecisionReceived) return;
            initialDecisionReceived = true;
            resolve(Boolean(value));
        };

        try {
            window.__tcfapi('addEventListener', 2, (tcData, success) => {
                if (!success || !tcData) {
                    finishInitialDecision(false);
                    return;
                }

                const ready = ['tcloaded', 'useractioncomplete'].includes(tcData.eventStatus);
                if (!ready) return;

                // Require an affirmative TCF consent signal for every visitor.
                // This is intentionally stricter than relying on region detection alone.
                const purposes = tcData.purpose?.consents || {};
                const vendors = tcData.vendor?.consents || {};
                const consentGranted = Boolean(
                    tcData.tcString &&
                    purposes[1] &&
                    purposes[3] &&
                    purposes[4] &&
                    vendors[755]
                );

                if (!initialDecisionReceived) {
                    finishInitialDecision(consentGranted);
                    return;
                }

                // A later user choice may grant or withdraw consent. Reload so
                // the ad slot and Google tag are recreated only from the new signal.
                if (tcData.eventStatus === 'useractioncomplete') {
                    const slot = $('overviewAd');
                    if (!consentGranted && slot) {
                        slot.hidden = true;
                        slot.replaceChildren();
                    }
                    window.location.reload();
                }
            });
        } catch {
            finishInitialDecision(false);
        }
    });
}
async function loadAdPlacement() {
    const slot = $('overviewAd');
    if (!slot) return;
    slot.hidden = true;
    slot.replaceChildren();
    try {
        const [adConfig, account] = await Promise.all([
            apiRequest(API.ads),
            apiRequest(API.subscription)
        ]);
        const planId = account?.plan?.plan_id || 'guest';
        if (!adConfig.enabled || !['free', 'guest'].includes(planId) || !navigator.onLine) return;
        if (!await hasValidAdvertisingConsent()) return;

        // Only request ads after the configured CMP confirms the required TCF signals.
        const ad = document.createElement('ins');
        ad.className = 'adsbygoogle';
        ad.style.display = 'block';
        ad.dataset.adClient = adConfig.client_id;
        ad.dataset.adSlot = adConfig.slot_id;
        ad.dataset.adFormat = 'auto';
        ad.dataset.fullWidthResponsive = 'true';
        slot.appendChild(ad);

        await loadAdsenseScript(adConfig.client_id);
        (window.adsbygoogle = window.adsbygoogle || []).push({});
        slot.hidden = false;
    } catch {
        slot.hidden = true;
        slot.replaceChildren();
        // Ads are optional and must never affect scanning or account access.
    }
}

async function loadPricing() {
    const grid = $('pricingGrid');
    if (!grid) return;
    try {
        const payload = await apiRequest(API.plans);
        const plans = payload.plans || {};
        const order = ['guest', 'free', 'pro', 'business'];
        grid.innerHTML = order.filter(key => plans[key]).map(key => {
            const plan = plans[key];
            const interval = key === 'business' ? ' / 7 months' :
                key === 'pro' ? ' / month' : key === 'guest' ? ' / month' : ' / forever';
            const price = Number(plan.price_usd).toFixed(2);
            const usageFeature = plan.limits?.scans_per_month
                ? [Number(plan.limits.scans_per_month).toLocaleString() + ' scans per month']
                : [];
            const features = [...usageFeature, ...(plan.features || [])].map(item =>
                '<li>' + escapeHtml(item) + '</li>'
            ).join('');
            return '<article class="panel pricing-card pricing-' + key + '">' +
                '<div class="eyebrow">' + escapeHtml(key.toUpperCase()) + ' PLAN</div>' +
                '<h2>' + escapeHtml(plan.name) + '</h2>' +
                '<div class="pricing-price">$' + price + '<span>' + interval + '</span></div>' +
                '<ul>' + features + '</ul>' +
                '<button class="secondary-button pricing-action" type="button" data-plan="' + key + '"' +
                '>' +
                (key === 'guest' ? 'Start scanning' : key === 'free' ? (state.authenticated ? 'Current plan' : 'Create a free account') :
                    'Request subscription') + '</button>' +
                '</article>';
        }).join('');
    } catch {
        grid.textContent = 'Plans are temporarily unavailable. Please try again.';
    }
}

function handlePaymentReturn() {
    const params = new URLSearchParams(window.location.search);
    const paymentState = params.get('payment');
    if (!paymentState) return;

    const messages = {
        success: ['Payment verified. Your subscription is now active.', 'success'],
        not_completed: ['Payment was not completed. No plan change was made.', 'info'],
        verification_failed: ['We could not verify the payment yet. Please contact support before trying again.', 'error']
    };
    const message = messages[paymentState];
    if (message) {
        showToast(message[0], message[1]);
        if (paymentState === 'success' || paymentState === 'verification_failed') {
            void loadAccount();
        }
    }

    params.delete('payment');
    const cleanUrl = window.location.pathname +
        (params.toString() ? '?' + params.toString() : '') +
        window.location.hash;
    window.history.replaceState({}, document.title, cleanUrl);
}

document.addEventListener('DOMContentLoaded', () => {
    startMonthEndCountdown('userMonthCountdown');
    const query = new URLSearchParams(window.location.search);
    const fragment = new URLSearchParams(window.location.hash.slice(1));
    const resetToken = fragment.get('reset_token');
    if (resetToken) {
        $('resetToken').value = resetToken;
        goToPage('account');
        setAuthMode('reset');
    }
    if (query.get('email_verified') === '1') {
        showToast('Your email address has been verified.', 'success');
        query.delete('email_verified');
        const clean = new URL(window.location.href);
        clean.searchParams.delete('email_verified');
        window.history.replaceState({}, '', clean.pathname + clean.search + clean.hash);
    } else if (query.get('email_verified') === '0') {
        showToast('That verification link is invalid or has expired.', 'error');
        const clean = new URL(window.location.href);
        clean.searchParams.delete('email_verified');
        window.history.replaceState({}, '', clean.pathname + clean.search + clean.hash);
    }

    handlePaymentReturn();
    bindEvents();
    void loadPricing();
    void loadAdPlacement();
    void loadAccount();

    loadModePreference();
    renderModeUI();
    if (state.onlineMode) {
        void refreshInternetStatus();
    }
    window.setInterval(() => {
        if (state.onlineMode) void refreshInternetStatus();
    }, 30000);
    // Keep the sidebar notification count current without requiring users to open My Account.
    window.setInterval(() => {
        if (state.authenticated && !document.hidden) void loadAccountNotifications();
    }, 45000);
    window.setInterval(() => { if (!document.hidden) { void loadOverview(true); void refreshServiceStatus(); if (state.authenticated) void loadAccountNotifications(); } }, 20000);
    window.addEventListener('online', refreshServiceStatus);
    window.addEventListener('offline', refreshServiceStatus);
    document.addEventListener('visibilitychange', () => {
        if (state.authenticated && !document.hidden) void loadAccountNotifications();
    });

    loadOverview();
});


/* =========================================
   ADVANCED EMAIL AND QR ANALYSIS
========================================= */
document.addEventListener('DOMContentLoaded', () => {
    const emailForm = $('emailAnalysisForm');
    const qrForm = $('qrAnalysisForm');

    if (emailForm) {
        emailForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const input = $('emailMessageInput');
            const button = $('emailAnalysisButton');
            const output = $('emailAnalysisResult');
            const message = input?.value || '';
            if (!message.trim()) return;
            button.disabled = true;
            button.textContent = 'Analyzing…';
            output.hidden = false;
            output.textContent = 'Reviewing email headers, language and embedded links…';
            try {
                const response = await apiRequest('/api/security/email/analyze', {
                    method: 'POST',
                    body: JSON.stringify({ message })
                });
                const result = response.data || {};
                const signalLines = (result.signals || []).map(item =>
                    '<li><strong>' + escapeHtml(item.severity) + '</strong> — ' +
                    escapeHtml(item.description) + '</li>'
                ).join('');
                output.innerHTML = '<strong>' + escapeHtml(result.verdict || 'REVIEW') +
                    ' · Risk ' + Number(result.risk_score || 0) + '/100</strong>' +
                    '<ul>' + (signalLines || '<li>No strong phishing indicators were found by these checks.</li>') +
                    '</ul><small>' + Number(result.links_checked || 0) +
                    ' link(s) inspected as text only. No links were opened.</small>';
            } catch (error) {
                output.textContent = error.message || 'Email analysis failed.';
            } finally {
                button.disabled = false;
                button.textContent = 'Analyze email';
            }
        });
    }

    if (qrForm) {
        qrForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const input = $('qrImageInput');
            const button = $('qrAnalysisButton');
            const output = $('qrAnalysisResult');
            const file = input?.files?.[0];
            if (!file) return;
            if (file.size > 2 * 1024 * 1024) {
                output.hidden = false;
                output.textContent = 'The image exceeds the 2 MB limit.';
                return;
            }
            button.disabled = true;
            button.textContent = 'Analyzing…';
            output.hidden = false;
            output.textContent = 'Decoding the QR code and checking its destination…';
            try {
                const body = new FormData();
                body.append('image', file);
                const response = await fetch('/api/security/qr/analyze', {
                    method: 'POST',
                    credentials: 'same-origin',
                    body
                });
                const payload = await response.json();
                if (!response.ok || payload?.success === false) {
                    throw new Error(payload?.error || 'QR analysis failed.');
                }
                const result = payload.data || {};
                const verdict = result.verdict || 'REVIEW';
                const risk = Number(result.risk_score ?? result.url_analysis?.final_risk_score ?? 0);
                output.innerHTML = '<strong>' + escapeHtml(verdict) +
                    (result.url_valid ? ' · Risk ' + risk + '/100' : '') +
                    '</strong><p>' + escapeHtml(result.message || result.validation_message || '') +
                    '</p><small>Decoded content: ' + escapeHtml(result.decoded_content || 'Not available') +
                    '<br>Destination opened: No</small>';
            } catch (error) {
                output.textContent = error.message || 'QR analysis failed.';
            } finally {
                button.disabled = false;
                button.textContent = 'Analyze QR code';
            }
        });
    }
});
