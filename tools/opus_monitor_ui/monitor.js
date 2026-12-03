"use strict";
const $ = id => document.getElementById(id);
let sites = {pc: "Узел A", riga: "Узел B"};
const states = {
  unset: "нет источника", waiting: "ожидание данных", loading: "чтение журнала",
  unreadable: "ошибка чтения", invalid: "неизвестный формат", stale: "нет свежих данных",
  live: "идёт тест", passed: "завершён", failed: "тест завершился ошибкой"
};
const numbers = new Intl.NumberFormat("ru-RU", {maximumFractionDigits: 1});
const seconds = ms => Math.floor(ms / 1000);
const format = value => Number.isFinite(value) ? numbers.format(value) : "—";
const percentFormat = new Intl.NumberFormat("ru-RU", {maximumFractionDigits: 2});
const timeLabel = ms => {
  const s = seconds(ms);
  return [Math.floor(s/3600), Math.floor(s/60)%60, s%60].map(n => String(n).padStart(2, "0")).join(":");
};
let direction = "pc", unit = "pps", data = null, offline = false;

function updateButtons(keys, active) {
  keys.forEach(id => $(id).setAttribute("aria-pressed", String(id === active)));
}
for (const name of Object.keys(sites)) {
  $(name).onclick = () => { direction = name; render(); };
}
for (const name of ["pps", "kbps"]) {
  $(name).onclick = () => { unit = name; render(); };
}

function draw(tx, rx) {
  const canvas = $("chart");
  const bounds = canvas.getBoundingClientRect();
  const w = Math.round(bounds.width), h = Math.round(bounds.height);
  if (!w || !h) return;
  const ratio = Math.min(window.devicePixelRatio || 1, 3);
  canvas.width = Math.round(w * ratio);
  canvas.height = Math.round(h * ratio);
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  const span = 60000;
  const end = Math.max(span, tx.at(-1)?.elapsed_ms || 0, rx.at(-1)?.elapsed_ms || 0);
  const start = end - span;
  const lines = [
    {samples: tx, field: "tx_" + unit, color: "#85e7ba", dash: []},
    {samples: rx, field: "rx_" + unit, color: "#ffcc7b", dash: [6, 4]}
  ];
  const values = lines.flatMap(({samples, field}) => samples.filter(s => s.elapsed_ms >= start)
    .map(s => s[field]).filter(Number.isFinite));
  $("chart-empty").hidden = values.length > 0;
  const highest = Math.max(1, ...values);
  const power = 10 ** Math.floor(Math.log10(highest));
  const max = [1, 2, 5, 10].find(n => n * power >= highest) * power;
  const left = 40, right = w - 12, top = 12, bottom = h - 24;
  const x = t => left + (t - start) / span * (right - left);
  const y = v => bottom - v / max * (bottom - top);
  ctx.font = "11px Segoe UI, sans-serif";
  ctx.textAlign = "right";
  [0, max/2, max].forEach(value => {
    ctx.strokeStyle = "#3b594d";
    ctx.beginPath(); ctx.moveTo(left, y(value)); ctx.lineTo(right, y(value)); ctx.stroke();
    ctx.fillStyle = "#bed2c6"; ctx.fillText(format(value), left - 8, y(value) + 3);
  });
  for (let i = 0; i <= 4; i++) {
    const t = start + i * span / 4;
    ctx.textAlign = i === 4 ? "right" : i === 0 ? "left" : "center";
    ctx.fillText(format(seconds(t)) + " с", x(t), h - 3);
  }
  for (const {samples, field, color, dash} of lines) {
    ctx.strokeStyle = color; ctx.fillStyle = color; ctx.lineWidth = 2; ctx.setLineDash(dash);
    ctx.beginPath();
    let previous = null;
    for (const point of samples) {
      if (point.elapsed_ms < start || !Number.isFinite(point[field])) { previous = null; continue; }
      const xx = x(point.elapsed_ms), yy = y(point[field]);
      if (previous === null || point.elapsed_ms - previous > 4000) {
        ctx.moveTo(xx, yy);
        ctx.fillRect(xx - 1, yy - 1, 2, 2);
      } else {
        ctx.lineTo(xx, yy);
      }
      previous = point.elapsed_ms;
    }
    ctx.stroke();
  }
}

function render() {
  updateButtons(Object.keys(sites), direction);
  updateButtons(["pps", "kbps"], unit);
  if (!data) return;
  const wan = data.topology === "wan";
  sites = wan ? {pc: "ПК", riga: "Рига"} : {pc: "Узел A", riga: "Узел B"};
  $("topology").textContent = wan ? "Испытание WAN" : "Локальная репетиция";
  $("route-via").textContent = wan ? "Париж" : "Локальный";
  for (const [site, name] of Object.entries(sites)) {
    $("route-" + site).textContent = name;
    $("footer-" + site).textContent = name;
    $(site).textContent = name + " → " + sites[site === "pc" ? "riga" : "pc"];
  }
  const other = direction === "pc" ? "riga" : "pc";
  const tx = data.sites[direction], rx = data.sites[other];
  const t = tx.sample, r = data.mismatch ? {} : rx.sample;
  const active = Object.values(data.sites).filter(s => s.state !== "unset");
  const status = $("status");
  const warnings = new Set(["invalid","unreadable","failed","stale"]);
  const warn = active.some(s => warnings.has(s.state));
  const done = active.length && active.every(s => s.state === "passed");
  const live = active.some(s => s.state === "live");
  status.dataset.kind = offline || data.mismatch || warn ? "warn" : done ? "passed" : live ? "live" : "waiting";
  status.textContent = offline ? "Монитор недоступен" : data.mismatch ? "Журналы не совпадают"
    : active.some(s => s.state === "failed") ? "Ошибка теста"
    : done ? "Тест завершён" : live ? "Идёт тест" : warn ? "Проверьте источник" : "Ожидание";
  for (const site of Object.keys(sites)) {
    const source = data.sites[site];
    $(site + "-state").textContent = states[source.state] +
      (source.invalid_lines ? " · пропущено строк: " + format(source.invalid_lines) : "");
  }
  const notice = $("notice");
  notice.textContent = offline ? "Связь с локальным монитором прервана. Показаны последние полученные значения."
    : data.mismatch ? "Источники относятся к разным сеансам или к одной стороне. Сопоставление приостановлено."
    : active.some(s => s.state === "stale") ? "Телеметрия перестала обновляться. Скорости относятся к последнему интервалу."
    : "";
  notice.hidden = !notice.textContent;
  const observed = [t.elapsed_ms, r.elapsed_ms].filter(Number.isFinite);
  $("duration").textContent = observed.length ? timeLabel(Math.max(...observed)) : "—";
  $("tx-label").textContent = "Отправка · " + sites[direction];
  $("rx-label").textContent = "Приём · " + sites[other];
  $("tx-value").textContent = format(t["tx_" + unit]);
  $("rx-value").textContent = format(r["rx_" + unit]);
  document.querySelectorAll(".metric-unit").forEach(el => { el.textContent = unit === "pps" ? "пак/с" : "кбит/с"; });
  const sub = unit === "pps" ? "kbps" : "pps", suffix = sub === "kbps" ? " кбит/с Opus" : " пак/с";
  $("tx-sub").textContent = format(t["tx_" + sub]) + suffix;
  $("rx-sub").textContent = format(r["rx_" + sub]) + suffix;
  const loss = data.losses[direction];
  $("loss").textContent = loss ? format(loss.missing) : "—";
  $("loss-note").textContent = loss ? "Из " + format(loss.sent) + " отправленных" +
    (loss.percent === null ? "" : " · " + (loss.percent > 0 && loss.percent < 0.01
      ? "<0,01" : percentFormat.format(loss.percent)) + " %") : "Ожидается сверка итогов";
  $("jitter").textContent = Number.isFinite(r.jitter_ms) ? format(r.jitter_ms) + " мс" : "—";
  for (const [id, val] of Object.entries({decoded: r.decoded_frames, plc: r.plc_frames, sent: t.tx_packets ?? loss?.sent,
    received: r.rx_packets, gaps: r.rx_sequence_gaps, reordered: r.rx_reordered, duplicates: r.rx_duplicates, late: r.rx_late})) {
    $(id).textContent = format(val);
  }
  const kind = t.local_source ?? r.remote_source;
  const proof = r.local_signal_verified ?? t.remote_signal_verified;
  const signal = $("signal");
  signal.hidden = !kind;
  if (kind) {
    const source = kind === "file" ? "Аудиофайл" : "Контрольный тон";
    const result = proof === true ? "Сигнал подтверждён получателем" : proof === false
      ? "Сигнал не подтверждён" : "Проверка сигнала по завершении";
    const detail = kind === "file" ? r.active_decoded_samples : r.remote_tone_frames;
    signal.textContent = source + " · " + result + (Number.isFinite(detail)
      ? " · " + format(detail) + (kind === "file" ? " активных отсчётов PCM" : " кадров с ожидаемым тоном") : "");
  }
  draw(tx.history, data.mismatch ? [] : rx.history);
}

async function poll() {
  try {
    const response = await fetch("/api/state", {cache: "no-store"});
    if (!response.ok) throw new Error("state unavailable");
    data = await response.json();
    offline = false;
  } catch {
    offline = true;
    $("status").textContent = "Монитор недоступен";
  }
  render();
  setTimeout(poll, 1000);
}
new ResizeObserver(render).observe($("chart").parentElement);
poll();
