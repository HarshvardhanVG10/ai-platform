// Visual effects, no dependencies: a 3D particle-globe background (canvas, own perspective maths),
// card tilt, number count-up and the theme switch.

// ---------------------------------------------------------------- theme
const THEME_KEY = "aip:theme";
function setTheme(t) { document.documentElement.dataset.theme = t; localStorage.setItem(THEME_KEY, t); }
setTheme(localStorage.getItem(THEME_KEY) || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
const toggleTheme = () => setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");

// ---------------------------------------------------------------- 3D globe
(function scene() {
  const cv = document.getElementById("scene"), g = cv.getContext("2d");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let W, H, dpr, pts = [], dust = [], mx = 0, my = 0, tx = 0, ty = 0, t = 0, running = true;

  const N = 170;
  for (let i = 0; i < N; i++) { // fibonacci sphere
    const y = 1 - (i / (N - 1)) * 2, r = Math.sqrt(1 - y * y), a = i * 2.399963;
    pts.push([Math.cos(a) * r, y, Math.sin(a) * r]);
  }
  for (let i = 0; i < 90; i++) dust.push([(Math.random() - .5) * 5, (Math.random() - .5) * 3.2, (Math.random() - .5) * 4, Math.random()]);

  function size() {
    dpr = Math.min(devicePixelRatio || 1, 2); W = innerWidth; H = innerHeight;
    cv.width = W * dpr; cv.height = H * dpr; g.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  addEventListener("resize", size); size();
  addEventListener("pointermove", (e) => { tx = e.clientX / W - .5; ty = e.clientY / H - .5; });
  document.addEventListener("visibilitychange", () => { running = !document.hidden; if (running) frame(); });

  const rot = (p, ax, ay) => { // rotate around X then Y
    let [x, y, z] = p, c = Math.cos(ax), s = Math.sin(ax);
    [y, z] = [y * c - z * s, y * s + z * c]; c = Math.cos(ay); s = Math.sin(ay);
    return [x * c + z * s, y, -x * s + z * c];
  };

  function frame() {
    if (!running) return;
    t += .0045; mx += (tx - mx) * .04; my += (ty - my) * .04;
    const light = document.documentElement.dataset.theme === "light";
    const R = Math.min(W, H) * .5, cx = W * .72 + mx * -40, cy = H * .5 + my * -30, F = 3.2;
    const proj = ([x, y, z]) => { const k = F / (F - z); return [cx + x * R * k, cy + y * R * k, z, k]; };
    g.clearRect(0, 0, W, H);

    const ax = .35 + my * .9, ay = t + mx * 1.6;
    const P = pts.map((p) => proj(rot(p, ax, ay)));

    // links between near neighbours
    g.lineWidth = 1;
    for (let i = 0; i < N; i++) for (let j = i + 1; j < N; j++) {
      const a = pts[i], b = pts[j], d = (a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2;
      if (d > .16) continue;
      const depth = (P[i][2] + P[j][2]) / 2, al = (1 - d / .16) * (.12 + .3 * (depth + 1) / 2);
      g.strokeStyle = `hsla(${255 - (depth + 1) * 35},${light ? 70 : 90}%,${light ? 50 : 70}%,${al})`;
      g.beginPath(); g.moveTo(P[i][0], P[i][1]); g.lineTo(P[j][0], P[j][1]); g.stroke();
    }
    // nodes
    for (let i = 0; i < N; i++) {
      const [x, y, z, k] = P[i], f = (z + 1) / 2;
      g.fillStyle = `hsla(${255 - f * 70},95%,${light ? 55 : 75}%,${.25 + f * .75})`;
      g.beginPath(); g.arc(x, y, (1 + f * 1.8) * k, 0, 6.2832); g.fill();
    }
    // orbit rings
    for (const [tilt, speed, col] of [[1.1, 1, 270], [-.5, -1.4, 190]]) {
      g.strokeStyle = `hsla(${col},90%,${light ? 55 : 70}%,.28)`; g.lineWidth = 1.2; g.beginPath();
      for (let i = 0; i <= 90; i++) {
        const a = (i / 90) * 6.2832, q = proj(rot(rot([Math.cos(a) * 1.35, 0, Math.sin(a) * 1.35], tilt, 0), ax, ay * speed));
        i ? g.lineTo(q[0], q[1]) : g.moveTo(q[0], q[1]);
      }
      g.stroke();
      const a = t * 4 * Math.abs(speed), q = proj(rot(rot([Math.cos(a) * 1.35, 0, Math.sin(a) * 1.35], tilt, 0), ax, ay * speed));
      g.fillStyle = `hsl(${col},100%,${light ? 50 : 75}%)`; g.shadowColor = `hsl(${col},100%,60%)`; g.shadowBlur = 16;
      g.beginPath(); g.arc(q[0], q[1], 3.2 * q[3], 0, 6.2832); g.fill(); g.shadowBlur = 0;
    }
    // drifting dust gives parallax depth
    for (const d of dust) {
      d[2] += .0016 + d[3] * .002; if (d[2] > 2) d[2] = -2;
      const [x, y, , k] = proj([d[0] - mx * .6, d[1] - my * .4, d[2] * .5]);
      g.fillStyle = light ? `rgba(90,60,200,${.12 * k})` : `rgba(190,200,255,${.22 * k})`;
      g.beginPath(); g.arc(x - W * .22, y, 1.2 * k, 0, 6.2832); g.fill();
    }
    if (!reduce) requestAnimationFrame(frame);
  }
  frame();
})();

// ---------------------------------------------------------------- tilt + spotlight
document.addEventListener("pointermove", (e) => {
  const el = e.target.closest?.(".tilt");
  for (const old of document.querySelectorAll(".tilt.hot")) if (old !== el) { old.classList.remove("hot"); old.style.removeProperty("--rx"); old.style.removeProperty("--ry"); }
  if (!el) return;
  const r = el.getBoundingClientRect(), x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
  el.classList.add("hot");
  el.style.setProperty("--ry", ((x - .5) * 12).toFixed(2) + "deg");
  el.style.setProperty("--rx", ((.5 - y) * 12).toFixed(2) + "deg");
  el.style.setProperty("--mx", (x * 100).toFixed(1) + "%"); el.style.setProperty("--my", (y * 100).toFixed(1) + "%");
});
document.addEventListener("pointerleave", () => { for (const el of document.querySelectorAll(".tilt.hot")) { el.classList.remove("hot"); el.style.removeProperty("--rx"); el.style.removeProperty("--ry"); } });

// Every stat card and chat suggestion tilts without the views having to ask.
// Number count-up for dashboard tiles ("$1.23", "1,204", "86%").
const seen = new WeakSet();
function countUp(el) {
  const m = /^(\D*)([\d,]+(?:\.\d+)?)(.*)$/.exec(el.textContent);
  if (!m || seen.has(el)) return; seen.add(el);
  const to = parseFloat(m[2].replace(/,/g, "")), dec = (m[2].split(".")[1] || "").length;
  if (!isFinite(to) || to === 0 || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const t0 = performance.now(), dur = 900;
  const step = (now) => {
    const k = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - k, 4), v = to * e;
    el.textContent = m[1] + (dec ? v.toFixed(dec) : Math.round(v).toLocaleString()) + m[3];
    if (k < 1) requestAnimationFrame(step); else el.textContent = m[0];
  };
  requestAnimationFrame(step);
}
new MutationObserver((muts) => {
  for (const mu of muts) for (const n of mu.addedNodes) {
    if (n.nodeType !== 1) continue;
    for (const el of [n, ...n.querySelectorAll(".stat, .chip")]) if (el.matches?.(".stat, .chip")) el.classList.add("tilt");
    for (const b of [n, ...n.querySelectorAll(".stat b")]) if (b.matches?.(".stat b")) countUp(b);
  }
}).observe(document.body, { childList: true, subtree: true });
