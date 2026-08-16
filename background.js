// PhishGuard — Service Worker (background.js)
// Координирует анализ URL и DOM, агрегирует результаты, управляет хранилищем и иконкой.

'use strict';

const RULES_URL = chrome.runtime.getURL('rules.json');
let rules = null;

// ---------- Загрузка конфигурации ----------

async function loadRules() {
  if (rules) return rules;
  try {
    const resp = await fetch(RULES_URL);
    rules = await resp.json();
  } catch (e) {
    console.error('PhishGuard: не удалось загрузить rules.json', e);
    rules = { thresholds: { suspicious: 3, phishing: 7 }, url: { keywords: [], weights: {}, maxLengthSafe: 75, maxSubdomains: 3, maxSpecialChars: 4 }, dom: { externalLinksRatio: 0.8, weights: {} }, whitelist: [] };
  }
  return rules;
}

// ---------- Перехват навигации ----------

chrome.webNavigation.onCommitted.addListener(async ({ tabId, url, frameId }) => {
  // Анализируем только основной фрейм страницы
  if (frameId !== 0) return;
  if (!url.startsWith('http://') && !url.startsWith('https://')) return;

  await loadRules();

  // Проверяем белый список
  try {
    const hostname = new URL(url).hostname.replace(/^www\./, '');
    if (rules.whitelist.some(w => hostname === w || hostname.endsWith('.' + w))) {
      await saveResult(tabId, url, { verdict: 'safe', score: 0, flags: [], whitelisted: true });
      updateIcon(tabId, 'safe');
      return;
    }
  } catch (_) {}

  // Анализ признаков URL
  const urlFlags = analyzeUrl(url);

  // Анализ признаков DOM (через content script)
  let domFlags = [];
  try {
    await chrome.scripting.executeScript({ target: { tabId }, files: ['content.js'] });
    domFlags = await requestDomFeatures(tabId);
  } catch (e) {
    console.warn('PhishGuard: ошибка анализа DOM —', e.message);
  }

  // Агрегация и вердикт
  const result = computeVerdict(urlFlags, domFlags);
  await saveResult(tabId, url, result);
  updateIcon(tabId, result.verdict);
});

// ---------- Анализ URL ----------

function analyzeUrl(url) {
  const cfg = rules.url;
  const w = cfg.weights;
  const flags = [];

  let parsed;
  try { parsed = new URL(url); } catch (_) { return flags; }

  const hostname = parsed.hostname;
  const full = url.toLowerCase();

  // Длина URL
  if (url.length > cfg.maxLengthSafe)
    flags.push({ id: 'url_long', weight: w.url_long ?? 1, label: 'Длинный URL' });

  // IP-адрес вместо домена
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname))
    flags.push({ id: 'ip_host', weight: w.ip_host ?? 3, label: 'IP-адрес вместо доменного имени' });

  // Количество поддоменов
  const subdomainCount = hostname.split('.').length - 2;
  if (subdomainCount > cfg.maxSubdomains)
    flags.push({ id: 'many_subdomains', weight: w.many_subdomains ?? 2, label: `Много поддоменов (${subdomainCount})` });

  // Подозрительные ключевые слова
  if (cfg.keywords.some(kw => full.includes(kw)))
    flags.push({ id: 'keyword_hit', weight: w.keyword_hit ?? 2, label: 'Подозрительное ключевое слово в URL' });

  // Отсутствие HTTPS
  if (parsed.protocol !== 'https:')
    flags.push({ id: 'no_https', weight: w.no_https ?? 1, label: 'Отсутствует HTTPS' });

  // Избыток спецсимволов
  const specials = (url.match(/[-@~%]/g) || []).length;
  if (specials > cfg.maxSpecialChars)
    flags.push({ id: 'special_chars', weight: w.special_chars ?? 1, label: `Много спецсимволов (${specials})` });

  // Нестандартный порт
  if (parsed.port && !['80', '443', ''].includes(parsed.port))
    flags.push({ id: 'port_in_url', weight: w.port_in_url ?? 2, label: `Нестандартный порт: ${parsed.port}` });

  return flags;
}

// ---------- Запрос признаков DOM ----------

function requestDomFeatures(tabId) {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => resolve([]), 3000);
    chrome.tabs.sendMessage(tabId, { type: 'GET_DOM_FEATURES' }, (response) => {
      clearTimeout(timeout);
      if (chrome.runtime.lastError || !response) return resolve([]);
      resolve(response.flags || []);
    });
  });
}

// ---------- Вычисление вердикта ----------

function computeVerdict(urlFlags, domFlags) {
  const all = [...urlFlags, ...domFlags];
  const score = all.reduce((sum, f) => sum + (f.weight || 0), 0);
  const { suspicious, phishing } = rules.thresholds;

  let verdict;
  if (score >= phishing) verdict = 'phishing';
  else if (score >= suspicious) verdict = 'suspicious';
  else verdict = 'safe';

  return { score, verdict, flags: all };
}

// ---------- Сохранение результата ----------

async function saveResult(tabId, url, result) {
  const key = `tab_${tabId}`;
  const entry = { url, result, ts: Date.now() };
  await chrome.storage.local.set({ [key]: entry });

  // Ведём журнал последних 50 проверок
  const logData = await chrome.storage.local.get('log');
  const log = logData.log || [];
  log.unshift({ url, verdict: result.verdict, score: result.score, ts: entry.ts });
  if (log.length > 50) log.length = 50;
  await chrome.storage.local.set({ log });
}

// ---------- Обновление иконки ----------

function updateIcon(tabId, verdict) {
  const colors = {
    safe:       '#4CAF50',
    suspicious: '#FF9800',
    phishing:   '#F44336'
  };
  const labels = {
    safe:       '✓',
    suspicious: '!',
    phishing:   '✗'
  };
  const color = colors[verdict] || '#9E9E9E';
  const text  = labels[verdict] || '?';

  chrome.action.setBadgeBackgroundColor({ tabId, color });
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setTitle({ tabId, title: `PhishGuard: ${verdict}` });
}

// ---------- Очистка при закрытии вкладки ----------

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`);
});
