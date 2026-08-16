// PhishGuard — Content Script (content.js)
// Выполняется в контексте веб-страницы в изолированной среде.
// Анализирует DOM и возвращает набор признаков в Service Worker.

'use strict';

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== 'GET_DOM_FEATURES') return;

  const flags = [];
  const weights = {
    has_password_field: 2,
    ext_links_ratio:    2,
    no_csp:             1,
    favicon_mismatch:   2,
    hidden_inputs:      1,
    no_title:           1,
    iframe_suspicious:  2
  };

  // 1. Форма с полем ввода пароля
  if (document.querySelector('input[type="password"]'))
    flags.push({ id: 'has_password_field', weight: weights.has_password_field, label: 'Обнаружена форма ввода пароля' });

  // 2. Доля внешних ссылок
  const links = document.querySelectorAll('a[href]');
  if (links.length > 0) {
    const host = location.hostname;
    const external = [...links].filter(a => {
      try { return new URL(a.href).hostname !== host; } catch (_) { return false; }
    }).length;
    if (external / links.length > 0.8)
      flags.push({ id: 'ext_links_ratio', weight: weights.ext_links_ratio, label: `Преобладают внешние ссылки (${Math.round(external / links.length * 100)}%)` });
  }

  // 3. Отсутствие Content Security Policy
  const hasCsp = [...document.querySelectorAll('meta[http-equiv]')]
    .some(m => m.getAttribute('http-equiv').toLowerCase() === 'content-security-policy');
  if (!hasCsp)
    flags.push({ id: 'no_csp', weight: weights.no_csp, label: 'Отсутствует Content Security Policy' });

  // 4. Несоответствие домена favicon
  const favicon = document.querySelector('link[rel*="icon"]');
  if (favicon && favicon.href) {
    try {
      const faviconHost = new URL(favicon.href).hostname;
      if (faviconHost && faviconHost !== location.hostname && faviconHost !== '')
        flags.push({ id: 'favicon_mismatch', weight: weights.favicon_mismatch, label: `Favicon загружается с чужого домена: ${faviconHost}` });
    } catch (_) {}
  }

  // 5. Скрытые поля форм (типичный признак клонированных страниц)
  const hiddenInputs = document.querySelectorAll('input[type="hidden"]').length;
  if (hiddenInputs > 5)
    flags.push({ id: 'hidden_inputs', weight: weights.hidden_inputs, label: `Много скрытых полей формы (${hiddenInputs})` });

  // 6. Пустой или отсутствующий заголовок страницы
  if (!document.title || document.title.trim().length < 2)
    flags.push({ id: 'no_title', weight: weights.no_title, label: 'Заголовок страницы отсутствует или пуст' });

  // 7. Подозрительные iframe (src ведёт на внешний домен)
  const iframes = document.querySelectorAll('iframe[src]');
  const suspiciousIframes = [...iframes].filter(f => {
    try { return new URL(f.src).hostname !== location.hostname; } catch (_) { return false; }
  });
  if (suspiciousIframes.length > 0)
    flags.push({ id: 'iframe_suspicious', weight: weights.iframe_suspicious, label: `Iframe с внешним источником (${suspiciousIframes.length} шт.)` });

  sendResponse({ flags });
  return true; // Асинхронный ответ
});
