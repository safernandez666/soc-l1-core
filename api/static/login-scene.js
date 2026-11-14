/* Escena del panel de marca del login: una lupa que recorre un flujo de
   binarios, encuentra el dígito anómalo, lo magnifica y lo marca.

   Es lo que hace el SOC: mucho tráfico normal, un analista que mira de cerca
   y un hallazgo. Se monta sola sobre `.login-brand-side` (canvas absoluto,
   detrás del `.inner` que ya tiene z-index 1), no toca nada más de la
   página y no corre si ese panel está oculto (< 900 px) ni si el usuario
   pidió menos movimiento (un solo cuadro fijo).

   three.js r186 vendorizado en /static/vendor. Los dígitos son UN solo
   `Points` con un atlas de dos glifos (una llamada de dibujo); el resto de
   la escena son cuatro mallas. Colores: solo tokens del producto
   (api/tailwind/input.css, tema oscuro). */

import * as THREE from '/static/vendor/three.module.min.js';

const ORTHO_H = 10;            // alto del mundo en unidades; el ancho sigue al aspecto
const COL_STEP = 0.36;
const ROW_STEP = 0.42;
const LENS_R = 0.72;           // radio del cristal
const MAGNIFY = 2.4;           // aumento máximo en el centro del cristal
const DIGIT_SIZE = 0.22;
const GLYPH_MALWARE = 2;       // tercer glifo del atlas: en qué se convierte el hallazgo
// El copy de marca (.inner: logo, nombre, lema) vive en el centro del panel,
// mide ~60 % del ancho y ~2.2 unidades de alto. Ahí los dígitos se apagan y
// la lupa no se posa. Semiejes de esa zona, en unidades de mundo.
const QUIET_RX = 3.4;
const QUIET_RY = 1.9;

// Paleta Gilera: lupa blanca (marca, tema oscuro -- el panel de marca del
// login siempre es oscuro) sobre dígitos grises, que encuentra una anomalía
// roja (terciario, el rojo del isotipo Gilera reservado para "amenaza").
const C_DIGIT = new THREE.Color('#c7c9cb');   // --color-gray-400 (los binarios)
const C_ANOMALY = new THREE.Color('#ff4d52'); // --color-soc-tertiary oscuro (rojo Gilera: la amenaza)
const C_RIM = '#bfbfbf';                      // --color-brand-300 oscuro (gris claro): el vidrio de la lupa
const C_HANDLE = '#ffffff';                   // --color-brand-fill oscuro (blanco): el mango

// Fases del ciclo, en segundos. scan: la lupa orbita el copy. lock: elige
// el hallazgo y va hacia él; su columna se detiene (la evidencia se
// congela). magnify: el cristal aumenta y el hallazgo se enciende. hold: se
// queda mirando. release: suelta, la columna vuelve a correr.
const PHASES = [
  ['scan', 3.2],
  ['lock', 0.8],
  ['magnify', 1.4],
  ['hold', 1.3],
  ['release', 0.9],
];
const CYCLE = PHASES.reduce((s, p) => s + p[1], 0);

function phaseAt(t) {
  let local = t % CYCLE;
  for (const [name, len] of PHASES) {
    if (local < len) return { name, k: local / len };
    local -= len;
  }
  return { name: 'scan', k: 0 };
}

const easeOutCubic = (x) => 1 - Math.pow(1 - x, 3);
const easeInOutSine = (x) => -(Math.cos(Math.PI * x) - 1) / 2;
const smoothstep = (x) => { const s = THREE.MathUtils.clamp(x, 0, 1); return s * s * (3 - 2 * s); };
const hash = (n) => {
  const s = Math.sin(n * 127.1 + 311.7) * 43758.5453;
  return s - Math.floor(s);
};

function drawSkull(ctx, cx, cy, s) {
  // Calavera dibujada a mano (nada de emojis: su color y su disponibilidad
  // dependen del sistema). Blanca sobre transparente, como los dígitos.
  ctx.fillStyle = '#fff';
  ctx.beginPath();
  ctx.arc(cx, cy - 0.08 * s, 0.3 * s, 0, Math.PI * 2);           // cráneo
  ctx.fill();
  ctx.fillRect(cx - 0.19 * s, cy + 0.05 * s, 0.38 * s, 0.24 * s);  // mandíbula
  ctx.globalCompositeOperation = 'destination-out';
  ctx.beginPath();
  ctx.arc(cx - 0.12 * s, cy - 0.1 * s, 0.085 * s, 0, Math.PI * 2);  // ojos
  ctx.arc(cx + 0.12 * s, cy - 0.1 * s, 0.085 * s, 0, Math.PI * 2);
  ctx.fill();
  ctx.beginPath();                                                // nariz
  ctx.moveTo(cx, cy + 0.02 * s);
  ctx.lineTo(cx - 0.045 * s, cy + 0.1 * s);
  ctx.lineTo(cx + 0.045 * s, cy + 0.1 * s);
  ctx.closePath();
  ctx.fill();
  for (const dx of [-0.1, -0.033, 0.033, 0.1]) {                  // dientes
    ctx.fillRect(cx + dx * s - 0.012 * s, cy + 0.15 * s, 0.024 * s, 0.14 * s);
  }
  ctx.globalCompositeOperation = 'source-over';
}

function glyphAtlas() {
  // Tres glifos en celdas iguales: "0", "1" y la calavera (malware), blancos
  // sobre transparente: el color lo pone cada punto.
  const cell = 96;
  const c = document.createElement('canvas');
  c.width = cell * 3;
  c.height = cell;
  const ctx = c.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.font = `600 ${Math.round(cell * 0.78)}px ui-monospace, "JetBrains Mono", Menlo, Consolas, monospace`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText('0', cell * 0.5, cell * 0.53);
  ctx.fillText('1', cell * 1.5, cell * 0.53);
  drawSkull(ctx, cell * 2.5, cell * 0.5, cell);
  const tex = new THREE.CanvasTexture(c);
  tex.minFilter = THREE.LinearFilter;
  tex.magFilter = THREE.LinearFilter;
  return tex;
}

const POINT_VERT = `
  attribute float aSize;
  attribute float aGlyph;
  attribute vec4 aColor;
  uniform float uScale;
  varying float vGlyph;
  varying vec4 vColor;
  void main() {
    vGlyph = aGlyph;
    vColor = aColor;
    vec4 mv = modelViewMatrix * vec4(position, 1.0);
    gl_Position = projectionMatrix * mv;
    gl_PointSize = aSize * uScale;
  }
`;

const POINT_FRAG = `
  precision mediump float;
  uniform sampler2D uAtlas;
  varying float vGlyph;
  varying vec4 vColor;
  void main() {
    vec2 uv = vec2((gl_PointCoord.x + vGlyph) / 3.0, 1.0 - gl_PointCoord.y);
    float a = texture2D(uAtlas, uv).a;
    if (a < 0.02) discard;
    gl_FragColor = vec4(vColor.rgb, vColor.a * a);
  }
`;

function buildScene() {
  const scene = new THREE.Scene();
  const camera = new THREE.OrthographicCamera(-1, 1, 1, -1, 0.1, 10);
  camera.position.z = 5;

  // --- el flujo de binarios -------------------------------------------------
  const cols = Math.ceil((ORTHO_H * 2.2) / COL_STEP) + 2;   // cubre hasta aspecto 2.2
  const rows = Math.ceil(ORTHO_H / ROW_STEP) + 3;
  const count = cols * rows;
  const positions = new Float32Array(count * 3);
  const sizes = new Float32Array(count);
  const glyphs = new Float32Array(count);
  const colors = new Float32Array(count * 4);
  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
  geo.setAttribute('aSize', new THREE.BufferAttribute(sizes, 1));
  geo.setAttribute('aGlyph', new THREE.BufferAttribute(glyphs, 1));
  geo.setAttribute('aColor', new THREE.BufferAttribute(colors, 4));
  const mat = new THREE.ShaderMaterial({
    uniforms: { uAtlas: { value: glyphAtlas() }, uScale: { value: 1 } },
    vertexShader: POINT_VERT,
    fragmentShader: POINT_FRAG,
    transparent: true,
    depthTest: false,
    depthWrite: false,
  });
  const points = new THREE.Points(geo, mat);
  points.frustumCulled = false;
  points.renderOrder = 0;
  scene.add(points);

  // Por columna: velocidad, opacidad (profundidad) y desplazamiento
  // acumulado; por dígito: glifo base, fila y cadencia de "cambio de bit".
  const colSpeed = new Float32Array(cols);
  const colAlpha = new Float32Array(cols);
  const colScroll = new Float32Array(cols);
  for (let c = 0; c < cols; c++) {
    colSpeed[c] = 0.3 + hash(c + 1) * 0.5;
    colAlpha[c] = 0.09 + hash(c + 77) * 0.13;
    colScroll[c] = hash(c + 5) * 10;
  }
  const baseGlyph = new Uint8Array(count);
  const y0 = new Float32Array(count);
  const flipPeriod = new Float32Array(count);
  const flipOffset = new Float32Array(count);
  for (let i = 0; i < count; i++) {
    baseGlyph[i] = hash(i + 3) < 0.5 ? 0 : 1;
    y0[i] = Math.floor(i / cols) * ROW_STEP;
    flipPeriod[i] = 2 + hash(i + 9) * 6;
    flipOffset[i] = hash(i + 13) * 10;
  }

  // --- la lupa --------------------------------------------------------------
  const lens = new THREE.Group();
  lens.position.z = 0.5;
  const glass = new THREE.Mesh(
    new THREE.CircleGeometry(LENS_R, 72),
    new THREE.MeshBasicMaterial({ color: C_ANOMALY, transparent: true, opacity: 0.045, depthWrite: false }),
  );
  glass.renderOrder = 1;
  const rim = new THREE.Mesh(
    new THREE.TorusGeometry(LENS_R, 0.038, 10, 96),
    new THREE.MeshBasicMaterial({ color: C_RIM }),
  );
  rim.renderOrder = 2;
  const handleLen = 1.15;
  const handle = new THREE.Mesh(
    new THREE.CylinderGeometry(0.05, 0.07, handleLen, 18),
    new THREE.MeshBasicMaterial({ color: C_HANDLE }),
  );
  const dir = new THREE.Vector2(Math.cos(-Math.PI / 4), Math.sin(-Math.PI / 4));
  handle.position.set(dir.x * (LENS_R + handleLen / 2), dir.y * (LENS_R + handleLen / 2), -0.05);
  handle.rotation.z = -Math.PI / 4 - Math.PI / 2;
  handle.renderOrder = 2;
  const collar = new THREE.Mesh(
    new THREE.CylinderGeometry(0.08, 0.08, 0.16, 18),
    new THREE.MeshBasicMaterial({ color: C_RIM }),
  );
  collar.position.set(dir.x * (LENS_R + 0.07), dir.y * (LENS_R + 0.07), -0.04);
  collar.rotation.z = handle.rotation.z;
  collar.renderOrder = 2;
  lens.add(glass, rim, handle, collar);
  scene.add(lens);

  // --- la marca del hallazgo ------------------------------------------------
  const reticle = new THREE.Mesh(
    new THREE.RingGeometry(0.27, 0.295, 64),
    new THREE.MeshBasicMaterial({ color: C_ANOMALY, transparent: true, opacity: 0, depthWrite: false }),
  );
  reticle.position.z = 0.6;
  reticle.renderOrder = 3;
  scene.add(reticle);

  return {
    scene, camera, points, mat, lens, reticle,
    cols, rows, count, positions, sizes, glyphs, colors,
    colSpeed, colAlpha, colScroll, baseGlyph, y0, flipPeriod, flipOffset,
  };
}

function wrapY(y, halfH) {
  const span = halfH * 2 + ROW_STEP * 2;
  const top = halfH + ROW_STEP;
  return ((((y + top) % span) + span) % span) - top;
}

export function mountLoginScene(host) {
  if (!host) return null;
  // Un solo cuadro fijo: si el usuario pidió menos movimiento, o con
  // `?scene=still` para revisar el cuadro clave (capturas, QA).
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    || new URLSearchParams(location.search).get('scene') === 'still';

  const canvas = document.createElement('canvas');
  canvas.className = 'login-scene';
  canvas.setAttribute('aria-hidden', 'true');
  Object.assign(canvas.style, {
    position: 'absolute', inset: '0', width: '100%', height: '100%', display: 'block',
  });
  host.insertBefore(canvas, host.firstChild);

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'low-power' });
  } catch (e) {
    canvas.remove();   // sin WebGL el panel queda como estaba: marca sobre fondo liso
    return null;
  }
  renderer.setClearColor(0x000000, 0);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));

  const S = buildScene();
  const timer = new THREE.Timer();
  timer.connect(document);

  let halfW = 1;
  const halfH = ORTHO_H / 2;
  let visible = false;

  function resize() {
    const w = host.clientWidth;
    const h = host.clientHeight;
    visible = w > 0 && h > 0 && getComputedStyle(host).display !== 'none';
    if (!visible) return;
    renderer.setSize(w, h, false);
    const aspect = w / h;
    halfW = halfH * aspect;
    S.camera.left = -halfW;
    S.camera.right = halfW;
    S.camera.top = halfH;
    S.camera.bottom = -halfH;
    S.camera.updateProjectionMatrix();
    // tamaño de punto: unidades de mundo -> píxeles del canvas
    S.mat.uniforms.uScale.value = (h / ORTHO_H) * renderer.getPixelRatio();
  }
  resize();

  // Columnas centradas; sobran a los lados en aspectos chicos.
  const colX = (c) => (c - (S.cols - 1) / 2) * COL_STEP;

  // 0 en el centro del copy, 1 fuera de la zona tranquila (suavizado).
  // `pad` agranda la zona: para la lupa se usa su radio, así ni el borde
  // del cristal pisa el texto.
  function quiet(x, y, pad = 0) {
    const rx = Math.min(QUIET_RX, halfW * 0.72) + pad;
    const ry = QUIET_RY + pad;
    const q = Math.hypot(x / rx, y / ry);
    return smoothstep((q - 0.75) / 0.5);
  }

  // --- estado del ciclo ----------------------------------------------------
  let anomaly = -1;
  let anomalyCol = -1;
  let lastPhase = '';
  let colHold = 0;          // 0 = la columna del hallazgo corre, 1 = detenida
  const lensPos = new THREE.Vector2(-halfW * 0.6, halfH * 0.5);
  const target = new THREE.Vector2();
  let magnify = 1;
  let anomT = 0;

  function digitPos(i, out) {
    const c = i % S.cols;
    out.x = colX(c);
    out.y = wrapY(S.y0[i] - S.colScroll[c], halfH);
    return out;
  }

  const tmp = new THREE.Vector2();
  function pickAnomaly(seed) {
    // Entre todos los dígitos en pantalla, el que mejor deja a la lupa
    // fuera del copy; un poco de azar entre los buenos para no ir siempre
    // a la misma esquina. Su columna se detiene, así que donde está, queda.
    const minX = -halfW + LENS_R + 0.3;
    const maxX = halfW - LENS_R - 0.3;
    const minY = -halfH + LENS_R + 0.3;
    const maxY = halfH - LENS_R - 0.3;
    let best = -1;
    let bestScore = -1;
    for (let i = 0; i < S.count; i++) {
      digitPos(i, tmp);
      if (tmp.x < minX || tmp.x > maxX || tmp.y < minY || tmp.y > maxY) continue;
      const score = quiet(tmp.x, tmp.y, LENS_R * 0.8) * (0.7 + 0.3 * hash(i * 1.37 + seed));
      if (score > bestScore) {
        bestScore = score;
        best = i;
      }
    }
    return best;
  }

  function update(t, dt) {
    const ph = phaseAt(t);
    if (ph.name === 'lock' && lastPhase !== 'lock') {
      anomaly = pickAnomaly(t);
      anomalyCol = anomaly >= 0 ? anomaly % S.cols : -1;
    }
    lastPhase = ph.name;

    // Las columnas corren; la del hallazgo frena mientras la lupa lo mira.
    const holding = ph.name === 'lock' || ph.name === 'magnify' || ph.name === 'hold';
    colHold = THREE.MathUtils.damp(colHold, holding ? 1 : 0, 5, dt);
    for (let c = 0; c < S.cols; c++) {
      const factor = c === anomalyCol ? 1 - colHold : 1;
      S.colScroll[c] += S.colSpeed[c] * dt * factor;
    }

    // Lupa: orbita, va al hallazgo, lo mira, lo suelta.
    if (ph.name === 'scan' || anomaly < 0) {
      // Recorrido lento alrededor del copy, siempre dentro del panel: se
      // demora en las bandas de arriba y de abajo y cruza rápido por los
      // costados (donde, si el panel es angosto, apenas roza el texto).
      const ax = halfW - LENS_R - 0.25;
      const ay = halfH - LENS_R - 0.5;
      const w = t * 0.3 + 0.6;
      target.set(ax * Math.cos(w), ay * Math.tanh(3 * Math.sin(w)));
      lensPos.x = THREE.MathUtils.damp(lensPos.x, target.x, 1.6, dt);
      lensPos.y = THREE.MathUtils.damp(lensPos.y, target.y, 1.6, dt);
    } else {
      digitPos(anomaly, target);
      const lambda = ph.name === 'lock' ? 4.5 : 14;
      lensPos.x = THREE.MathUtils.damp(lensPos.x, target.x, lambda, dt);
      lensPos.y = THREE.MathUtils.damp(lensPos.y, target.y, lambda, dt);
    }
    const bob = ph.name === 'scan' ? Math.sin(t * 1.7) * 0.04 : 0;
    S.lens.position.set(lensPos.x, lensPos.y + bob, 0.5);

    // Aumento y encendido del hallazgo.
    if (ph.name === 'magnify') {
      magnify = 1 + (MAGNIFY - 1) * easeOutCubic(ph.k);
      anomT = easeOutCubic(Math.min(1, ph.k * 1.4));
    } else if (ph.name === 'hold') {
      magnify = MAGNIFY;
      anomT = 1;
    } else if (ph.name === 'release') {
      magnify = 1 + (MAGNIFY - 1) * (1 - easeInOutSine(ph.k));
      anomT = 1 - easeInOutSine(ph.k);
    } else {
      magnify = 1;
      anomT = 0;
    }

    // Dígitos.
    const k = magnify - 1;
    const pos = S.positions;
    const col = S.colors;
    const lx = lensPos.x;
    const ly = lensPos.y + bob;
    for (let i = 0; i < S.count; i++) {
      const c = i % S.cols;
      let x = colX(c);
      let y = wrapY(S.y0[i] - S.colScroll[c], halfH);
      let size = DIGIT_SIZE;
      let alpha = S.colAlpha[c] * (0.15 + 0.85 * quiet(x, y));
      const flip = Math.floor((t + S.flipOffset[i]) / S.flipPeriod[i]) & 1;
      S.glyphs[i] = S.baseGlyph[i] ^ flip;

      let r, g, b;
      if (k > 0) {
        const dx = x - lx;
        const dy = y - ly;
        const d = Math.hypot(dx, dy);
        if (d < LENS_R && d > 1e-4) {
          const q = d / LENS_R;
          const gain = 1 + k * (1 - q * q);          // ojo de pez: más en el centro
          const rr = Math.min(d * gain, LENS_R - 0.1);
          x = lx + (dx / d) * rr;
          y = ly + (dy / d) * rr;
          size *= gain;
          // El cristal ilumina lo que tiene debajo, esté donde esté.
          alpha = Math.min(0.9, S.colAlpha[c] * (1 + k * 0.9));
        } else if (d <= 1e-4) {
          size *= magnify;
          alpha = Math.min(0.9, S.colAlpha[c] * (1 + k * 0.9));
        }
      }
      if (i === anomaly) {
        // El dígito se revela como malware: a mitad del encendido cambia de
        // glifo con un "pop" de tamaño, y queda naranja mientras dura.
        const reveal = smoothstep((anomT - 0.35) / 0.3);
        if (reveal > 0.5) S.glyphs[i] = GLYPH_MALWARE;
        const pop = Math.sin(Math.PI * reveal) * 0.45;
        size *= 1 + 0.45 * anomT + pop;
        alpha = alpha + (1 - alpha) * anomT;
        r = C_DIGIT.r + (C_ANOMALY.r - C_DIGIT.r) * anomT;
        g = C_DIGIT.g + (C_ANOMALY.g - C_DIGIT.g) * anomT;
        b = C_DIGIT.b + (C_ANOMALY.b - C_DIGIT.b) * anomT;
      } else {
        r = C_DIGIT.r; g = C_DIGIT.g; b = C_DIGIT.b;
      }
      pos[i * 3] = x;
      pos[i * 3 + 1] = y;
      pos[i * 3 + 2] = 0;
      S.sizes[i] = size;
      col[i * 4] = r; col[i * 4 + 1] = g; col[i * 4 + 2] = b; col[i * 4 + 3] = alpha;
    }
    S.points.geometry.attributes.position.needsUpdate = true;
    S.points.geometry.attributes.aSize.needsUpdate = true;
    S.points.geometry.attributes.aGlyph.needsUpdate = true;
    S.points.geometry.attributes.aColor.needsUpdate = true;

    // Retícula sobre el hallazgo.
    if (anomT > 0 && anomaly >= 0) {
      digitPos(anomaly, tmp);
      S.reticle.position.set(tmp.x, tmp.y, 0.6);
      const pulse = 0.65 + 0.35 * Math.pow(Math.sin(t * 5), 2);
      S.reticle.material.opacity = anomT * pulse;
      S.reticle.scale.setScalar(1 + 0.08 * (1 - pulse));
      S.reticle.rotation.z = t * 0.6;
    } else {
      S.reticle.material.opacity = 0;
    }
  }

  function frame() {
    timer.update();
    if (!visible) return;
    update(timer.getElapsed(), Math.min(timer.getDelta(), 0.1));
    renderer.render(S.scene, S.camera);
  }

  if (reduced) {
    // Un cuadro fijo en mitad de "hold": la lupa sobre el hallazgo. Se
    // simula el ciclo hasta ahí (es barato) y se dibuja una vez.
    const tHold = PHASES[0][1] + PHASES[1][1] + PHASES[2][1] + PHASES[3][1] / 2;
    const still = () => {
      if (!visible) return;
      const step = 1 / 30;
      for (let t = 0; t < tHold; t += step) update(t, step);
      renderer.render(S.scene, S.camera);
    };
    still();
    new ResizeObserver(() => { resize(); still(); }).observe(host);
    return renderer;
  }

  new ResizeObserver(resize).observe(host);
  renderer.setAnimationLoop(frame);
  return renderer;
}

mountLoginScene(document.querySelector('.login-brand-side'));
