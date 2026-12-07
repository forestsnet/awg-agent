/* Панель агента AmneziaWG.
 *
 * Без фреймворка и сборки: три файла, один запрос на каждый, работает
 * сразу. Список обновляется раз в секунду, поэтому строки не
 * перерисовываются целиком — меняем только те узлы, где текст реально
 * другой. Иначе на каждом тике слетает выделение и закрывается
 * переименование.
 *
 * Иконки — lucide (ISC), вшиты путями: тянуть ради полутора десятков
 * значков библиотеку с CDN на сервер клиента незачем.
 */

const ICONS = {
  caretUp: '<path d="m18 15-6-6-6 6"/>',
  caretDown: '<path d="m6 9 6 6 6-6"/>',
  shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
  search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
  plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  wifi: '<path d="M12 20h.01"/><path d="M8.5 16.429a5 5 0 0 1 7 0"/><path d="M5 12.859a10 10 0 0 1 14 0"/><path d="M2 8.82a15 15 0 0 1 20 0"/>',
  down: '<path d="M12 5v14"/><path d="m19 12-7 7-7-7"/>',
  up: '<path d="M12 19V5"/><path d="m5 12 7-7 7 7"/>',
  qr: '<rect width="5" height="5" x="3" y="3" rx="1"/><rect width="5" height="5" x="16" y="3" rx="1"/><rect width="5" height="5" x="3" y="16" rx="1"/><path d="M21 16h-3a2 2 0 0 0-2 2v3"/><path d="M21 21v.01"/><path d="M12 7v3a2 2 0 0 1-2 2H7"/><path d="M3 12h.01"/><path d="M12 3h.01"/><path d="M12 16v.01"/><path d="M16 12h1"/><path d="M21 12v.01"/><path d="M12 21v-1"/>',
  power: '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>',
  trash: '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><path d="M10 11v6"/><path d="M14 11v6"/>',
  close: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  copy: '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>',
  moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9"/>',
  gauge: '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>',
  archive: '<rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/>',
  chart: '<path d="M3 3v16a2 2 0 0 0 2 2h16"/><rect x="7" y="13" width="3" height="5" rx="1"/><rect x="12" y="9" width="3" height="9" rx="1"/><rect x="17" y="5" width="3" height="13" rx="1"/>',
  magnet: '<path d="m6 15-4-4 6.75-6.77a7.79 7.79 0 0 1 11 11L13 22l-4-4 6.39-6.36a2.14 2.14 0 0 0-3-3L6 15"/><path d="m5 8 4 4"/><path d="m12 15 4 4"/>',
  scroll: '<path d="M19 17V5a2 2 0 0 0-2-2H4"/><path d="M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3"/>',
};

const icon = (name, size = 18) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor"
     stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ''}</svg>`;

// Значки, расставленные в разметке: подставляем один раз при загрузке.
function paintIcons(root = document) {
  root.querySelectorAll('[data-icon]').forEach((el) => {
    el.innerHTML = icon(el.dataset.icon, Number(el.dataset.size) || 18);
    el.removeAttribute('data-icon');
  });
}

const $ = (id) => document.getElementById(id);

const state = {
  clients: [], filter: '', timer: null,
  prev: new Map(), totals: { rx: 0, tx: 0, at: 0 }, confirm: null,
  sort: null,
};

/* ── Транспорт ──────────────────────────────────────────────────── */

async function api(path, options = {}) {
  const res = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...options });
  if (res.status === 401) { showLogin(); throw new Error('Не авторизован'); }
  if (!res.ok) {
    let msg = `Ошибка ${res.status}`;
    try { msg = (await res.json()).error || msg; } catch (e) { /* пусто */ }
    throw new Error(msg);
  }
  return res.status === 204 ? null : res.json();
}

/* ── Мелочи ─────────────────────────────────────────────────────── */

function toast(text, kind = '') {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.innerHTML = `<span class="ic">${icon(kind === 'err' ? 'alert' : 'check', 16)}</span><span></span>`;
  el.lastElementChild.textContent = text;
  $('toasts').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 220); }, 3200);
}

const fmtBytes = (n) => {
  if (!n) return '0 Б';
  const u = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), u.length - 1);
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
};

const fmtAgo = (iso) => {
  if (!iso) return 'не подключался';
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.round(s)} с назад`;
  if (s < 3600) return `${Math.round(s / 60)} мин назад`;
  if (s < 86400) return `${Math.round(s / 3600)} ч назад`;
  return `${Math.round(s / 86400)} дн назад`;
};

// «Онлайн» — хендшейк не старше трёх минут: keepalive 25 секунд, две
// пропущенные попытки ещё не значат, что клиент отвалился.
const isLive = (iso) => !!iso && (Date.now() - new Date(iso).getTime()) < 180000;
const initials = (name) => (name || '?').trim().slice(0, 2).toUpperCase();

// Цвет аватара выводим из имени: одно и то же имя — один и тот же цвет,
// глазу проще найти нужную строку. Оттенок держим в палитре акцента.
function avatarStyle(name) {
  let h = 0;
  for (const ch of name || '') h = (h * 31 + ch.charCodeAt(0)) % 360;
  return { bg: `hsl(${h} 72% 92%)`, fg: `hsl(${h} 58% 34%)` };
}

const setText = (el, value) => { if (el && el.textContent !== value) el.textContent = value; };

/* ── Тема ───────────────────────────────────────────────────────── */

function currentTheme() {
  return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}
function paintThemeButton() {
  $('theme-btn').innerHTML = icon(currentTheme() === 'dark' ? 'sun' : 'moon', 18);
}
$('theme-btn').addEventListener('click', () => {
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('theme', next);
  paintThemeButton();
});

/* ── Экраны ─────────────────────────────────────────────────────── */

function showLogin() {
  $('app').classList.add('hidden');
  $('login').classList.remove('hidden');
  stopPolling();
  setTimeout(() => $('password').focus(), 40);
}

function showApp() {
  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
  refresh();
  startPolling();
}

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('login-error').textContent = '';
  try {
    await api('/api/session', {
      method: 'POST',
      body: JSON.stringify({ password: $('password').value, remember: true }),
    });
    $('password').value = '';
    showApp();
  } catch (err) {
    $('login-error').textContent =
      err.message === 'Не авторизован' ? 'Неверный пароль' : err.message;
  }
});

$('logout-btn').addEventListener('click', async () => {
  await fetch('/api/session', { method: 'DELETE' });
  showLogin();
});

/* ── Данные ─────────────────────────────────────────────────────── */

async function refresh() {
  try {
    const [clients, health] = await Promise.all([
      api('/api/wireguard/client'), api('/api/health'),
    ]);
    state.clients = clients;
    renderHealth(health);
    render();
  } catch (err) {
    if (err.message !== 'Не авторизован') console.error(err);
  }
}

function startPolling() {
  stopPolling();
  // Только при открытой вкладке: фоновая не должна долбить сервер.
  state.timer = setInterval(() => {
    if (document.visibilityState === 'visible') refresh();
  }, 1000);
}
function stopPolling() { if (state.timer) clearInterval(state.timer); state.timer = null; }
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state.timer) refresh();
});

/* ── Сортировка ─────────────────────────────────────────────────── */

const stamp = (iso) => (iso ? new Date(iso).getTime() || null : null);

// Адреса сравниваем по октетам, иначе 10.8.0.10 встаёт выше 10.8.0.9.
// Ключ строковый, с ведущими нулями: тип один и для IPv4, и для всего
// остального, что может оказаться в поле.
function ipKey(addr) {
  const first = String(addr || '').split(',')[0].trim().split('/')[0];
  const parts = first.split('.');
  if (parts.length === 4 && parts.every((o) => /^\d{1,3}$/.test(o)))
    return parts.map((o) => o.padStart(3, '0')).join('.');
  return first.toLowerCase();
}

// Сортируем по тому, что видно в строке. `dir` — направление первого
// клика: имена и адреса по возрастанию, числа и время от большего,
// срок действия от ближайшего — чаще всего нужно именно так.
const SORTS = {
  name:  { dir:  1, get: (c) => (c.name || '').trim() },
  addr:  { dir:  1, get: (c) => ipKey(c.address) },
  rate:  { dir: -1, get: (c) => c.rateBps || 0 },
  quota: { dir: -1, get: (c) => (c.quotaBytes ? (c.quotaUsed || 0) / c.quotaBytes : null) },
  till:  { dir:  1, get: (c) => stamp(c.expiresAt) },
  shake: { dir: -1, get: (c) => stamp(c.latestHandshakeAt) },
  rx:    { dir: -1, get: (c) => c.transferRx || 0 },
  tx:    { dir: -1, get: (c) => c.transferTx || 0 },
  total: { dir: -1, get: (c) => (c.transferRx || 0) + (c.transferTx || 0) },
  state: { dir: -1, get: (c) => (c.enabled ? 1 : 0) },
};

// Пустое значение уходит вниз в обе стороны: клиент без квоты не должен
// всплывать первым, когда смотришь, у кого лимит на исходе. Равные
// значения добиваем именем, иначе порядок внутри группы случайный.
function comparator({ key, dir }) {
  const get = SORTS[key].get;
  const byName = (a, b) => (a.name || '').localeCompare(b.name || '', 'ru');
  return (a, b) => {
    const x = get(a);
    const y = get(b);
    const xe = x === null || x === undefined || x === '';
    const ye = y === null || y === undefined || y === '';
    if (xe || ye) return xe && ye ? byName(a, b) : (xe ? 1 : -1);
    const cmp = typeof x === 'string' ? x.localeCompare(y, 'ru')
      : (x < y ? -1 : x > y ? 1 : 0);
    return cmp ? dir * cmp : byName(a, b);
  };
}

function paintSortbar() {
  for (const btn of $('sortbar').querySelectorAll('button[data-sort]')) {
    const on = !!state.sort && state.sort.key === btn.dataset.sort;
    btn.classList.toggle('active', on);
    btn.querySelector('.ind').innerHTML =
      on ? icon(state.sort.dir > 0 ? 'caretUp' : 'caretDown', 12) : '';
  }
}

// Первый клик — направление по умолчанию, второй — обратное, третий
// снимает сортировку и возвращает порядок, в котором строки отдал агент.
$('sortbar').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-sort]');
  if (!btn || !SORTS[btn.dataset.sort]) return;
  const key = btn.dataset.sort;
  const cur = state.sort;
  state.sort = !cur || cur.key !== key ? { key, dir: SORTS[key].dir }
    : cur.dir === SORTS[key].dir ? { key, dir: -cur.dir }
    : null;
  if (state.sort) localStorage.setItem('sort', `${state.sort.key}:${state.sort.dir}`);
  else localStorage.removeItem('sort');
  paintSortbar();
  render();
});

// Выбор держим в браузере: порядок строк — привычка админа, а не
// настройка узла, и переживать перелогин она должна.
(() => {
  const [key, dir] = String(localStorage.getItem('sort') || '').split(':');
  if (SORTS[key] && (dir === '1' || dir === '-1')) state.sort = { key, dir: Number(dir) };
  paintSortbar();
})();

/* ── Отрисовка ──────────────────────────────────────────────────── */

function applyBrand(vpn) {
  // Один агент работает и как AmneziaWG, и как обычный WireGuard.
  // Название сервера обязано совпадать с тем, что он на самом деле
  // поднял: «AmneziaWG» над WireGuard-сервером — это не мелочь, а
  // повод потом полчаса искать несуществующую обфускацию.
  const name = vpn === 'wg' ? 'WireGuard' : 'AmneziaWG';
  document.title = name;
  setText($('login-brand'), name);
  setText($('brand-title'), name);
}

function renderHealth(h) {
  // В подзаголовке — то, что спрашивают чаще всего: куда подключаться.
  // Раньше здесь висел список включённых параметров обфускации: читать
  // его каждый раз незачем, а места он занимал больше, чем всё
  // остальное вместе.
  setText($('server-info'), [h.interface, h.endpoint].filter(Boolean).join(' · '));

  // Поколение протокола — короткой пилюлей, подробности в подсказке.
  const badge = $('proto-badge');
  applyBrand(h.vpn);
  if (h.vpn === 'wg') {
    // Название уже сказало «WireGuard» — второй раз не повторяем.
    badge.classList.add('hidden');
  } else {
    badge.classList.remove('hidden');
    const extras = [];
    if (h.header_protection) extras.push('HeaderProtectionKey');
    if (h.random_trailers) extras.push('RandomTrailers');
    if (h.disable_cookies) extras.push('DisableCookies');
    const gen = h.protocol === 3 ? (h.random_trailers || h.disable_cookies ? '3.1' : '3.0') : '2.0';
    setText(badge, `AWG ${gen}`);
    badge.title = extras.length ? extras.join(', ') : 'Jc, S1–S4, H1–H4, I1–I5';
  }

  $('iface-state').classList.toggle('down', !h.up);
  setText($('iface-text'), h.up ? 'активен' : 'не запущен');

  // Версия и хэш сборки в подвале. «dev» — собрано руками, не из CI.
  const build = h.build && h.build !== 'dev' ? ` · сборка ${h.build}` : '';
  setText($('foot-version'), `forestsnet agent ${h.agent || ''}${build}`.trim());
  if (h.repo) $('foot-repo').href = h.repo;
}

function renderStats() {
  const now = Date.now();
  const rx = state.clients.reduce((a, c) => a + (c.transferRx || 0), 0);
  const tx = state.clients.reduce((a, c) => a + (c.transferTx || 0), 0);
  setText($('s-total'), String(state.clients.length));
  setText($('s-online'), String(state.clients.filter((c) => isLive(c.latestHandshakeAt)).length));
  setText($('s-rx'), fmtBytes(rx));
  setText($('s-tx'), fmtBytes(tx));

  const dt = (now - state.totals.at) / 1000;
  if (state.totals.at && dt > 0.2) {
    setText($('s-rx-rate'), `${fmtBytes(Math.max(0, rx - state.totals.rx) / dt)}/с`);
    setText($('s-tx-rate'), `${fmtBytes(Math.max(0, tx - state.totals.tx) / dt)}/с`);
  }
  state.totals = { rx, tx, at: now };
}

function rowTemplate(id) {
  const row = document.createElement('div');
  row.className = 'row';
  row.dataset.id = id;
  row.innerHTML = `
    <div class="who">
      <div class="avatar"></div>
      <div style="min-width:0">
        <div class="name-line">
          <div class="name" data-act="rename" title="Нажмите, чтобы переименовать"></div>
          <span class="tag reason hidden"></span>
        </div>
        <div class="meta"></div>
        <div class="quota hidden">
          <span class="bar"><i></i></span><span class="qtext"></span>
        </div>
      </div>
    </div>
    <div class="shake"><span class="pill"></span><span class="ago"></span></div>
    <div class="traffic">
      <div class="col">
        <span class="val">${icon('down', 15)}<span class="rx"></span></span>
        <span class="rate rx-rate"></span>
      </div>
      <div class="col">
        <span class="val">${icon('up', 15)}<span class="tx"></span></span>
        <span class="rate tx-rate"></span>
      </div>
    </div>
    <div class="row-actions">
      <button class="icon" data-act="qr" title="QR и конфиг">${icon('qr', 17)}</button>
      <button class="icon" data-act="limits" title="Лимит и срок">${icon('gauge', 17)}</button>
      <button class="icon" data-act="usage" title="Расход по дням">${icon('chart', 17)}</button>
      <button class="icon" data-act="toggle">${icon('power', 17)}</button>
      <button class="icon warn" data-act="del" title="Удалить">${icon('trash', 17)}</button>
    </div>`;
  return row;
}

function render() {
  const q = state.filter.trim().toLowerCase();
  let list = q
    ? state.clients.filter((c) =>
        c.name.toLowerCase().includes(q) || (c.address || '').includes(q))
    : state.clients;

  // Копией: без фильтра `list` — это сам state.clients, и сортировка на
  // месте переставляла бы массив, который в этот момент перезаписывает
  // опрос. Порядок считаем здесь, а не на агенте: дёргать его на каждый
  // клик по подписи незачем.
  if (state.sort) list = [...list].sort(comparator(state.sort));

  $('empty').classList.toggle('hidden', state.clients.length > 0);
  $('sortbar').classList.toggle('hidden', state.clients.length === 0);

  const box = $('rows');
  const now = Date.now();
  const seen = new Set();

  list.forEach((c, index) => {
    seen.add(c.id);
    let row = box.querySelector(`.row[data-id="${c.id}"]`);
    if (!row) { row = rowTemplate(c.id); box.appendChild(row); }
    if (box.children[index] !== row) box.insertBefore(row, box.children[index] || null);

    row.classList.toggle('off', !c.enabled);
    const avatar = row.querySelector('.avatar');
    setText(avatar, initials(c.name));
    const tone = avatarStyle(c.name);
    if (avatar.style.background !== tone.bg) {
      avatar.style.background = tone.bg;
      avatar.style.color = tone.fg;
    }

    const nameEl = row.querySelector('.name');
    if (!nameEl.querySelector('input')) setText(nameEl, c.name);
    const meta = [c.address];
    if (c.rateBps) meta.push(fmtRate(c.rateBps));
    if (c.endpoint) meta.push(c.endpoint);
    setText(row.querySelector('.meta'), meta.join(' · '));
    row.querySelector('.pill').classList.toggle('live', isLive(c.latestHandshakeAt));
    setText(row.querySelector('.ago'), fmtAgo(c.latestHandshakeAt));
    setText(row.querySelector('.rx'), fmtBytes(c.transferRx));
    setText(row.querySelector('.tx'), fmtBytes(c.transferTx));

    // Скорость считаем из разницы счётчиков: отдельной ручки нет, а
    // лишний запрос раз в секунду тут ни к чему.
    const prev = state.prev.get(c.id);
    if (prev && now > prev.at) {
      const dt = (now - prev.at) / 1000;
      const rxr = Math.max(0, (c.transferRx || 0) - prev.rx) / dt;
      const txr = Math.max(0, (c.transferTx || 0) - prev.tx) / dt;
      setText(row.querySelector('.rx-rate'), rxr > 256 ? `${fmtBytes(rxr)}/с` : '');
      setText(row.querySelector('.tx-rate'), txr > 256 ? `${fmtBytes(txr)}/с` : '');
    }
    state.prev.set(c.id, { rx: c.transferRx || 0, tx: c.transferTx || 0, at: now });

    renderQuota(row, c);

    const toggle = row.querySelector('[data-act="toggle"]');
    toggle.title = c.enabled ? 'Выключить' : 'Включить';
    toggle.classList.toggle('warn', c.enabled);
  });

  for (const row of [...box.children]) {
    if (!seen.has(row.dataset.id)) row.remove();
  }
  renderStats();
}

const PERIOD_LABEL = {
  none: 'без сброса', day: 'в день', week: 'в неделю', month: 'в месяц', year: 'в год',
};

const fmtDate = (iso) => {
  if (!iso) return '';
  const d = new Date(iso);
  return d.toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric' });
};

// «Через сколько» показываем крупно: точная дата сброса счётчика никому
// не нужна, а «через 3 дня» читается с одного взгляда.
function fmtIn(iso) {
  if (!iso) return '';
  const s = (new Date(iso).getTime() - Date.now()) / 1000;
  if (s <= 0) return 'вот-вот';
  if (s < 3600) return `через ${Math.round(s / 60)} мин`;
  if (s < 86400) return `через ${Math.round(s / 3600)} ч`;
  return `через ${Math.round(s / 86400)} дн`;
}

function renderQuota(row, c) {
  const box = row.querySelector('.quota');
  const reason = row.querySelector('.reason');

  const tag = c.disabledReason === 'quota' ? ['лимит', 'quota-tag']
    : c.disabledReason === 'expired' ? ['срок истёк', 'expired-tag']
    : c.enabled ? null : ['выключен', ''];
  reason.classList.toggle('hidden', !tag);
  if (tag) {
    setText(reason, tag[0]);
    reason.className = `tag reason ${tag[1]}`;
  }

  if (!c.quotaBytes && !c.expiresAt) { box.classList.add('hidden'); return; }
  box.classList.remove('hidden');

  const parts = [];
  if (c.quotaBytes) {
    const share = Math.min(1, c.quotaUsed / c.quotaBytes);
    box.querySelector('i').style.width = `${(share * 100).toFixed(1)}%`;
    box.classList.toggle('warn', share >= 0.8 && share < 1);
    box.classList.toggle('over', share >= 1);
    box.querySelector('.bar').classList.remove('hidden');
    parts.push(`${fmtBytes(c.quotaUsed)} из ${fmtBytes(c.quotaBytes)}`);
    if (c.quotaPeriod !== 'none') parts.push(`сброс ${fmtIn(c.quotaResetAt)}`);
  } else {
    box.querySelector('.bar').classList.add('hidden');
  }
  if (c.expiresAt) parts.push(`до ${fmtDate(c.expiresAt)}`);
  setText(box.querySelector('.qtext'), parts.join(' · '));
}

/* ── Лимит и срок ───────────────────────────────────────────────── */

let limitsFor = null;
let logCtx = null;

// Единицу подбираем по величине, а число округляем: показывать
// «9.313225746154785e-7 ГБ» вместо «безлимита» — это издевательство.
function splitSize(bytes) {
  const units = [[1099511627776, 'ТБ'], [1073741824, 'ГБ'], [1048576, 'МБ']];
  for (const [step] of units) {
    if (bytes >= step) return [String(Math.round((bytes / step) * 100) / 100), String(step)];
  }
  return ['', '1073741824'];
}

function syncUnlimited() {
  const noLimit = $('limit-unlimited').checked;
  $('limit-value').disabled = noLimit;
  $('limit-unit').disabled = noLimit;
  $('limit-period').disabled = noLimit;
  const noRate = $('rate-unlimited').checked;
  $('limit-rate').disabled = noRate;
  $('limit-expires').disabled = $('expires-never').checked;
}
$('limit-unlimited').addEventListener('change', syncUnlimited);
$('rate-unlimited').addEventListener('change', syncUnlimited);
// Копия скачивается обычной загрузкой: сессия уедет кукой, а браузер
// положит архив туда же, куда кладёт всё остальное. Внутри приватные
// ключи — поэтому и кнопка, а не автоматическая рассылка куда-нибудь.
$('backup-btn').addEventListener('click', () => {
  window.location.href = '/api/backup/archive';
  toast('Собираем копию');
});

$('expires-never').addEventListener('change', () => {
  // Сняли «бессрочно» — подставляем сегодняшний день, чтобы человеку
  // было от чего отталкиваться: пустое поле даты браузеры и так рисуют
  // сегодняшним числом, и понять, задан срок или нет, по нему нельзя.
  if (!$('expires-never').checked && !$('limit-expires').value) {
    $('limit-expires').value = new Date().toISOString().slice(0, 10);
  }
  syncUnlimited();
});

function openLimits(client) {
  limitsFor = client.id;
  $('limits-title').textContent = `Лимит и срок — ${client.name}`;

  const [value, unit] = splitSize(client.quotaBytes || 0);
  $('limit-unlimited').checked = !client.quotaBytes;
  $('limit-value').value = value;
  $('limit-unit').value = unit;
  $('limit-period').value = client.quotaPeriod || 'none';

  $('rate-unlimited').checked = !client.rateBps;
  $('limit-rate').value = client.rateBps ? String(Math.round(client.rateBps / 1e6)) : '';

  $('expires-never').checked = !client.expiresAt;
  $('limit-expires').value = client.expiresAt ? client.expiresAt.slice(0, 10) : '';
  $('limit-torrent-exempt').checked = !!client.torrentExempt;
  $('limit-torrent-noban').checked = !!client.torrentNoBan;
  $('limit-log-enabled').checked = !!client.logEnabled;
  logCtx = { id: client.id, name: client.name };
  $('limit-tg').value = client.telegramId || '';
  $('limit-email').value = client.email || '';
  syncUnlimited();
  openModal('limits-modal');
  setTimeout(() => (client.quotaBytes ? $('limit-value') : $('limit-unlimited')).focus(), 40);
}

$('limits-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!limitsFor) return;
  const value = parseFloat($('limit-value').value || '0');
  const bytes = $('limit-unlimited').checked
    ? 0
    : Math.max(0, Math.round((isNaN(value) ? 0 : value) * Number($('limit-unit').value)));
  const expires = $('expires-never').checked ? '' : $('limit-expires').value;
  try {
    await api(`/api/wireguard/client/${limitsFor}/quota`, {
      method: 'PUT',
      body: JSON.stringify({ bytes, period: $('limit-period').value }),
    });
    await api(`/api/wireguard/client/${limitsFor}/expires`, {
      method: 'PUT',
      // Срок отсчитываем до конца указанного дня, а не до его начала:
      // «работает до 31-го» значит, что 31-е ещё рабочее.
      body: JSON.stringify({ at: expires ? `${expires}T23:59:59` : null }),
    });
    // Скорость в мегабитах: в битах её никто не набирает.
    const mbit = parseFloat($('limit-rate').value || '0');
    const bps = $('rate-unlimited').checked
      ? 0
      : Math.max(0, Math.round((isNaN(mbit) ? 0 : mbit) * 1e6));
    await api(`/api/wireguard/client/${limitsFor}/rate`, {
      method: 'PUT',
      body: JSON.stringify({ bps }),
    });
    await api(`/api/wireguard/client/${limitsFor}/contact`, {
      method: 'PUT',
      body: JSON.stringify({
        telegram_id: $('limit-tg').value.trim() || null,
        email: $('limit-email').value.trim() || null,
      }),
    });
    await api(`/api/wireguard/client/${limitsFor}/torrent`, {
      method: 'PUT',
      body: JSON.stringify({
        exempt: $('limit-torrent-exempt').checked,
        noban: $('limit-torrent-noban').checked,
      }),
    });
    await api(`/api/wireguard/client/${limitsFor}/log`, {
      method: 'PUT',
      body: JSON.stringify({ enabled: $('limit-log-enabled').checked }),
    });
    closeModal('limits-modal');
    toast(bytes ? `Лимит ${fmtBytes(bytes)} ${PERIOD_LABEL[$('limit-period').value]}` : 'Без лимита');
    await refresh();
  } catch (err) { toast(err.message, 'err'); }
});

$('limit-reset').addEventListener('click', async () => {
  if (!limitsFor) return;
  try {
    await api(`/api/wireguard/client/${limitsFor}/quota/reset`, { method: 'POST' });
    closeModal('limits-modal');
    toast('Счётчик обнулён');
    await refresh();
  } catch (err) { toast(err.message, 'err'); }
});

function fmtLogEntry(e) {
  const at = (e.at || '').replace('T', ' ').replace('Z', '');
  const k = e.kind || '?';
  let d;
  if (k === 'connected') d = `подключился${e.endpoint ? ' — ' + e.endpoint : ''}`;
  else if (k === 'disconnected') d = `отключился — ${e.seconds != null ? e.seconds + ' c, ' : ''}↓${fmtBytes(e.rx || 0)} ↑${fmtBytes(e.tx || 0)}${e.reason ? ' · ' + e.reason : ''}`;
  else if (k === 'traffic') d = `трафик ↓${fmtBytes(e.rx || 0)} ↑${fmtBytes(e.tx || 0)} (Δ↓${fmtBytes(e.rxDelta || 0)} Δ↑${fmtBytes(e.txDelta || 0)})${e.endpoint ? ' · ' + e.endpoint : ''}`;
  else if (k === 'torrent') {
    // Что сработало (агент 1.2.0+): сигнатура, куда шёл пакет, UDP-порт программы клиента.
    const sig = { dht: 'DHT', tracker: 'UDP-трекер', utp: 'uTP' }[e.sig] || e.sig || '';
    const what = sig ? `${sig}${e.dst ? ' → ' + e.dst : ''}${e.sport ? ', порт программы ' + e.sport : ''}` : '';
    d = `торрент${e.peer ? ' — ' + e.peer : ''}${what ? ' · ' + what : ''}${e.ban ? ' · бан ' + fmtLeft(e.ban) : ''}`;
  }
  else if (k === 'torrent_unban') d = 'бан за торрент снят';
  else if (k === 'log') d = `лог ${e.state || ''}`;
  else if (k === 'zone') d = `зона${e.zone_id ? ' ' + e.zone_id : ''}`;
  else d = k;
  return `${at}  ${d}`;
}

async function openLog(id, name) {
  logCtx = { id, name, rows: [] };
  $('log-title').textContent = `Логи — ${name}`;
  $('log-meta').textContent = '';
  $('log-body').textContent = 'загрузка…';
  openModal('log-modal');
  try {
    const data = await api(`/api/wireguard/client/${id}/log?limit=1000`);
    const rows = data.entries || [];
    logCtx.rows = rows;
    $('log-meta').textContent = `${data.logEnabled ? 'логи включены' : 'логи выключены'} · показано ${rows.length} · размер ${fmtBytes(data.sizeBytes || 0)}`;
    $('log-body').textContent = rows.length ? rows.map(fmtLogEntry).join('\n') : 'пусто';
  } catch (err) {
    $('log-body').textContent = 'ошибка: ' + err.message;
  }
}

$('limit-log-view').addEventListener('click', () => {
  if (logCtx && logCtx.id) openLog(logCtx.id, logCtx.name);
});

$('log-download').addEventListener('click', () => {
  if (!logCtx || !logCtx.rows || !logCtx.rows.length) return toast('Пусто', 'err');
  const text = logCtx.rows.map((r) => JSON.stringify(r)).join('\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'application/x-ndjson' }));
  a.download = `${(logCtx.name || 'client').replace(/[^\w.-]+/g, '_')}.log.jsonl`;
  a.click();
  URL.revokeObjectURL(a.href);
});

$('log-purge').addEventListener('click', () => {
  if (!logCtx || !logCtx.id) return;
  askConfirm('Очистить логи?', `Удалить все сохранённые логи «${logCtx.name}». Отменить нельзя.`, 'Очистить', async () => {
    try {
      await api(`/api/wireguard/client/${logCtx.id}/log`, { method: 'DELETE' });
      toast('Логи очищены');
      openLog(logCtx.id, logCtx.name);
    } catch (err) { toast(err.message, 'err'); }
  });
});

const fmtRate = (bps) => (bps >= 1e9
  ? `${(bps / 1e9).toFixed(bps % 1e9 ? 1 : 0)} Гбит/с`
  : `${Math.round(bps / 1e6)} Мбит/с`);

/* ── Расход по дням ─────────────────────────────────────────────── */

async function openUsage(client) {
  $('usage-title').textContent = `Расход — ${client.name}`;
  $('usage-chart').innerHTML = '<span class="muted">…</span>';
  openModal('usage-modal');
  const data = await api(`/api/wireguard/client/${client.id}/usage?days=30`);
  drawUsage(data);
}

function drawUsage(data) {
  const days = data.days || [];
  const rx = days.reduce((a, d) => a + d.rx, 0);
  const tx = days.reduce((a, d) => a + d.tx, 0);
  setText($('usage-rx'), fmtBytes(rx));
  setText($('usage-tx'), fmtBytes(tx));
  setText($('usage-total'), `всего за всё время ${fmtBytes(data.total || 0)}`);

  const W = 600, H = 150, pad = 18;
  const peak = Math.max(1, ...days.map((d) => d.rx + d.tx));
  const step = (W - pad) / Math.max(1, days.length);
  const barW = Math.max(3, step * 0.62);

  // Рисуем SVG руками: библиотека графиков ради тридцати столбиков —
  // это лишние сто килобайт на сервер клиента.
  const bars = days.map((d, i) => {
    const x = pad + i * step;
    const hRx = ((d.rx / peak) * (H - 24)) || 0;
    const hTx = ((d.tx / peak) * (H - 24)) || 0;
    const title = `${d.date.slice(8)}.${d.date.slice(5, 7)} — принято ${fmtBytes(d.rx)}, отдано ${fmtBytes(d.tx)}`;
    return `<g><title>${title}</title>`
      + `<rect class="bar-tx" x="${x}" y="${H - hTx}" width="${barW}" height="${hTx}" rx="2"/>`
      + `<rect class="bar-rx" x="${x}" y="${H - hTx - hRx}" width="${barW}" height="${hRx}" rx="2"/>`
      + `</g>`;
  }).join('');

  const labels = days.map((d, i) => (i % 5 === 0
    ? `<text class="lbl" x="${pad + i * step}" y="${H + 14}">${d.date.slice(8)}.${d.date.slice(5, 7)}</text>`
    : '')).join('');

  $('usage-chart').innerHTML =
    `<svg viewBox="0 -10 ${W + pad} ${H + 30}" preserveAspectRatio="none">
       <line class="grid" x1="0" y1="${H}" x2="${W + pad}" y2="${H}"/>
       <text class="lbl" x="0" y="8">${fmtBytes(peak)}</text>
       ${bars}${labels}
     </svg>`;
}

/* ── Действия ───────────────────────────────────────────────────── */

$('search').addEventListener('input', (e) => { state.filter = e.target.value; render(); });

const openModal = (id) => $(id).classList.remove('hidden');
const closeModal = (id) => $(id).classList.add('hidden');

document.addEventListener('click', (e) => {
  const closer = e.target.closest('[data-close]');
  if (closer) closer.closest('.modal').classList.add('hidden');
  if (e.target.classList.contains('modal')) e.target.classList.add('hidden');
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') document.querySelectorAll('.modal').forEach((m) => m.classList.add('hidden'));
});

$('add-btn').addEventListener('click', () => {
  $('create-name').value = '';
  $('create-tg').value = '';
  $('create-email').value = '';
  openModal('create-modal');
  setTimeout(() => $('create-name').focus(), 40);
});

$('create-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const name = $('create-name').value.trim();
  if (!name) return;
  const body = { name };
  const tg = $('create-tg').value.trim();
  const email = $('create-email').value.trim();
  if (tg) body.telegram_id = tg;
  if (email) body.email = email;
  try {
    await api('/api/wireguard/client', { method: 'POST', body: JSON.stringify(body) });
    closeModal('create-modal');
    toast(`Клиент «${name}» создан`);
    await refresh();
  } catch (err) { toast(err.message, 'err'); }
});

async function openTorrent() {
  try {
    const t = await api('/api/torrent');
    $('tor-enabled').checked = !!t.enabled;
    $('tor-url').value = t.webhookUrl || '';
    $('tor-secret').value = '';
    $('tor-secret-set').textContent = t.webhookSecretSet
      ? '— задан, оставьте пустым чтобы не менять' : '— не задан';
    $('tor-node').value = t.nodeName || '';
    // 0 — осмысленное значение (без бана), «|| 3600» его затирало.
    $('tor-dur').value = String(t.blockDuration ?? 3600);
    const c = t.counters || {};
    const hits = (c.dht || 0) + (c.utp || 0) + (c.tracker || 0);
    const banned = t.banned || [];
    $('tor-status').textContent =
      (t.nftAvailable === false ? 'nft не установлен — блокировка не работает · ' : '')
      + `${t.active ? 'активна' : 'не загружена'} · вебхук ${t.webhookConfigured ? 'настроен' : 'не настроен'}`
      + ` · исключений ${t.exemptCount || 0} · дропов ${hits} · в бане ${banned.length}`;
    renderBanned(banned);
    $('tor-update-status').textContent = '—';
    openModal('torrent-modal');
  } catch (err) { toast(err.message, 'err'); }
}

function fmtLeft(sec) {
  const m = Math.ceil((sec || 0) / 60);
  return m >= 60 ? `${Math.floor(m / 60)} ч ${m % 60} мин` : `${m} мин`;
}

function renderBanned(rows) {
  const box = $('tor-banned');
  box.textContent = '';
  $('tor-banned-wrap').hidden = !rows.length;
  for (const r of rows) {
    const line = document.createElement('div');
    line.className = 'pair';
    line.style.alignItems = 'center';
    line.style.justifyContent = 'space-between';
    const label = document.createElement('span');
    label.textContent = `${r.name || r.id} — ещё ${fmtLeft(r.expiresIn)}`;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'secondary';
    btn.textContent = 'Снять';
    btn.addEventListener('click', async () => {
      try {
        await api(`/api/wireguard/client/${r.id}/unban`, { method: 'POST' });
        toast(`Бан снят: ${r.name || r.id}`);
        await openTorrent();
      } catch (err) { toast(err.message, 'err'); }
    });
    line.append(label, btn);
    box.append(line);
  }
}
$('torrent-btn').addEventListener('click', openTorrent);

$('torrent-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = {
    enabled: $('tor-enabled').checked,
    webhook_url: $('tor-url').value.trim(),
    node_name: $('tor-node').value.trim(),
    block_duration: Math.max(0, parseInt($('tor-dur').value || '0', 10) || 0),
  };
  const secret = $('tor-secret').value;
  if (secret) body.webhook_secret = secret;   // пустой — не меняем
  try {
    const r = await api('/api/torrent', { method: 'PUT', body: JSON.stringify(body) });
    closeModal('torrent-modal');
    toast(r.webhookConfigured ? 'Сохранено, вебхук настроен' : 'Сохранено');
  } catch (err) { toast(err.message, 'err'); }
});

$('tor-update').addEventListener('click', async () => {
  $('tor-update-status').textContent = 'Проверяю…';
  try {
    const u = await api('/api/update');
    if (!u.updateAvailable) {
      $('tor-update-status').textContent = `Актуально (сборка ${u.current})`;
      return;
    }
    $('tor-update-status').textContent = `Есть обновление ${u.current} → ${u.latest}, применяю…`;
    const r = await api('/api/update', { method: 'POST' });
    $('tor-update-status').textContent = r.applied
      ? 'Обновлено, агент перезапускается'
      : (r.detail || r.hint || 'Пересоздайте контейнер на хосте');
  } catch (err) { $('tor-update-status').textContent = err.message; }
});

function askConfirm(title, text, okText, onOk) {
  $('confirm-title').textContent = title;
  $('confirm-text').textContent = text;
  $('confirm-ok').textContent = okText;
  state.confirm = onOk;
  openModal('confirm-modal');
}
$('confirm-ok').addEventListener('click', async () => {
  const fn = state.confirm;
  closeModal('confirm-modal');
  state.confirm = null;
  if (fn) await fn();
});

$('rows').addEventListener('click', async (e) => {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const id = el.closest('.row').dataset.id;
  const client = state.clients.find((c) => c.id === id);
  if (!client) return;

  try {
    if (el.dataset.act === 'qr') return openQr(client);
    if (el.dataset.act === 'limits') return openLimits(client);
    if (el.dataset.act === 'usage') return openUsage(client);
    if (el.dataset.act === 'rename') return startRename(el, client);
    if (el.dataset.act === 'toggle') {
      await api(`/api/wireguard/client/${id}/${client.enabled ? 'disable' : 'enable'}`,
        { method: 'POST' });
      toast(client.enabled
        ? `«${client.name}» выключен`
        : client.disabledReason === 'quota'
          ? `«${client.name}» включён, счётчик обнулён`
          : `«${client.name}» включён`);
      return refresh();
    }
    if (el.dataset.act === 'del') {
      return askConfirm(
        `Удалить «${client.name}»?`,
        'Конфиг перестанет работать сразу, восстановить его нельзя.',
        'Удалить',
        async () => {
          await api(`/api/wireguard/client/${id}`, { method: 'DELETE' });
          toast(`«${client.name}» удалён`);
          refresh();
        },
      );
    }
  } catch (err) { toast(err.message, 'err'); }
});

/* Переименование прямо в строке: модалка ради одного поля — лишний шаг. */
function startRename(nameEl, client) {
  if (nameEl.querySelector('input')) return;
  const input = document.createElement('input');
  input.value = client.name;
  input.maxLength = 120;
  nameEl.textContent = '';
  nameEl.appendChild(input);
  input.focus();
  input.select();

  const finish = async (save) => {
    const value = input.value.trim();
    nameEl.textContent = client.name;
    if (!save || !value || value === client.name) return;
    try {
      await api(`/api/wireguard/client/${client.id}/name`,
        { method: 'PUT', body: JSON.stringify({ name: value }) });
      toast('Имя изменено');
      refresh();
    } catch (err) { toast(err.message, 'err'); }
  };
  input.addEventListener('blur', () => finish(true));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); input.blur(); }
    if (e.key === 'Escape') { e.preventDefault(); finish(false); }
  });
}

async function openQr(client) {
  $('qr-name').textContent = client.name;
  $('qr-download').href = `/api/wireguard/client/${client.id}/configuration`;
  $('qr-body').innerHTML = '<span class="muted">…</span>';
  openModal('qr-modal');
  const res = await fetch(`/api/wireguard/client/${client.id}/qrcode.svg`);
  $('qr-body').innerHTML = await res.text();
  $('qr-copy').onclick = async () => {
    const conf = await fetch(`/api/wireguard/client/${client.id}/configuration`).then((r) => r.text());
    try {
      await navigator.clipboard.writeText(conf);
      toast('Конфиг в буфере');
    } catch (err) {
      toast('Браузер не дал доступ к буферу — скачайте файлом', 'err');
    }
  };
}

/* ── Старт ──────────────────────────────────────────────────────── */

paintIcons();
paintThemeButton();
(async () => {
  // Здоровье отдаётся без пароля: имя протокола нужно и на экране
  // входа, до того как пустили внутрь.
  fetch('/api/health')
    .then((r) => r.json())
    .then((h) => applyBrand(h.vpn))
    .catch(() => {});
  try {
    const s = await fetch('/api/session').then((r) => r.json());
    s.authenticated ? showApp() : showLogin();
  } catch (e) { showLogin(); }
})();
