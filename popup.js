// PhishGuard — Popup Script (popup.js)
// Считывает результат последней проверки из chrome.storage.local и отображает его.

'use strict';

const VERDICT_CONFIG = {
  safe: {
    icon:  '✅',
    label: 'Страница безопасна',
    cls:   'safe'
  },
  suspicious: {
    icon:  '⚠️',
    label: 'Страница подозрительна',
    cls:   'suspicious'
  },
  phishing: {
    icon:  '🚨',
    label: 'Вероятный фишинг!',
    cls:   'phishing'
  }
};

function weightClass(w) {
  if (w >= 3) return 'w3';
  if (w >= 2) return 'w2';
  return 'w1';
}

function formatTs(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  const pad = n => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function truncateUrl(url, max = 55) {
  return url.length > max ? url.slice(0, max) + '…' : url;
}

function renderResult(data) {
  const root = document.getElementById('root');
  if (!data) {
    root.innerHTML = `<p class="err-text">Нет данных для текущей вкладки.<br>Перейдите на любую веб-страницу.</p>`;
    return;
  }

  const { url, result, ts } = data;
  const { verdict, score, flags, whitelisted } = result;
  const cfg = VERDICT_CONFIG[verdict] || { icon: '❓', label: 'Статус неизвестен', cls: 'loading' };

  // Статус-карточка
  let statusHtml = `
    <div class="status-card ${cfg.cls}">
      <div class="status-icon">${cfg.icon}</div>
      <div class="status-text-wrap">
        <div class="status-label">${cfg.label}</div>
        <div class="status-score">
          ${whitelisted ? 'Домен в белом списке' : `Суммарный балл: ${score}`}
        </div>
      </div>
    </div>`;

  // URL
  let urlHtml = `
    <div class="url-block">
      <div class="url-text">${truncateUrl(url)}</div>
    </div>`;

  // Признаки
  let flagsHtml = '';
  if (!whitelisted) {
    const items = (flags && flags.length > 0)
      ? flags.map(f => `
          <div class="flag-item">
            <span class="flag-dot ${weightClass(f.weight)}"></span>
            <span>${f.label}</span>
            <span class="flag-weight">+${f.weight}</span>
          </div>`).join('')
      : `<div class="no-flags">Подозрительных признаков не выявлено</div>`;

    flagsHtml = `
      <div class="flags-section">
        <div class="flags-title">Выявленные признаки</div>
        ${items}
      </div>`;
  }

  // Подвал
  const footerHtml = `
    <div class="footer">
      <span class="ts-text">Проверено в ${formatTs(ts)}</span>
      ${whitelisted ? '<span class="whitelist-badge">Белый список</span>' : ''}
    </div>`;

  root.innerHTML = statusHtml + urlHtml + flagsHtml + footerHtml;
}

// Основная точка входа
chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
  if (!tabs || tabs.length === 0) {
    renderResult(null);
    return;
  }
  const tabId = tabs[0].id;
  const key = `tab_${tabId}`;

  try {
    const stored = await chrome.storage.local.get(key);
    renderResult(stored[key] || null);
  } catch (e) {
    document.getElementById('root').innerHTML =
      `<p class="err-text">Ошибка загрузки данных: ${e.message}</p>`;
  }
});
