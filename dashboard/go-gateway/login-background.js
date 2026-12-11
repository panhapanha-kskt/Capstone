/* Gateway-bundled copy of soc-ambient-bg.js: sign-in fetches no protected assets. */
(function (global) {
  "use strict";

  const CONFIG = Object.freeze({
    particleDensity: 1 / 40000, smallDensity: 1 / 24000,
    maxParticles: 55, minDesktopParticles: 25, minSmallParticles: 12,
    connectionDistance: 158, maxConnectionsPerNode: 2,
    lineOpacity: 0.075, nodeOpacity: 0.38, driftSpeed: 7,
    packetFrequency: 0.32, maxPackets: 3, packetSpeed: 0.27,
    frameRateTarget: 30, maxFrameDelta: 0.05, maxPixelRatio: 2,
    topologyInterval: 0.55
  });
  const TAU = Math.PI * 2;
  let active = null;

  function sprite(size, color) {
    const image = document.createElement("canvas");
    image.width = image.height = size;
    const context = image.getContext("2d");
    if (!context) return null;
    const gradient = context.createRadialGradient(size / 2, size / 2, 0,
      size / 2, size / 2, size / 2);
    gradient.addColorStop(0, color);
    gradient.addColorStop(0.22, color.replace(/, [\d.]+\)$/, ", 0.34)"));
    gradient.addColorStop(1, "rgba(0, 0, 0, 0)");
    context.fillStyle = gradient;
    context.fillRect(0, 0, size, size);
    return image;
  }

  function init() {
    if (active) return active;
    const canvas = document.querySelector("[data-soc-ambient-canvas]");
    if (!canvas || !canvas.getContext) return null;
    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return null;

    const motion = global.matchMedia("(prefers-reduced-motion: reduce)");
    const nodes = [], edges = [], packets = [], buckets = new Map();
    const lights = [
      { x: 0.13, y: 0.28, phase: 0, scale: 1.0, depth: 0.45 },
      { x: 0.75, y: 0.18, phase: 2.3, scale: 1.2, depth: 1 },
      { x: 0.64, y: 0.82, phase: 4.4, scale: 0.8, depth: 0.7 }
    ];
    const lightSprite = sprite(256, "rgba(54, 173, 210, 0.62)");
    const nodeSprite = sprite(16, "rgba(103, 223, 241, 0.9)");
    let width = 1, height = 1, ratio = 1, frame = 0, lastTime = 0;
    let elapsed = 0, topologyTime = 0, packetIn = 2.5, resizeTimer = 0;
    let pointerX = 0, pointerY = 0, parallaxX = 0, parallaxY = 0;
    let destroyed = false;

    function resize() {
      if (destroyed) return;
      const nextWidth = Math.max(1, global.innerWidth);
      const nextHeight = Math.max(1, global.innerHeight);
      const nextRatio = Math.min(global.devicePixelRatio || 1, CONFIG.maxPixelRatio);
      if (nextWidth === width && nextHeight === height && nextRatio === ratio) return;
      const oldWidth = width, oldHeight = height;
      width = nextWidth; height = nextHeight; ratio = nextRatio;
      canvas.width = Math.round(width * ratio);
      canvas.height = Math.round(height * ratio);
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      const small = width < 760;
      const count = Math.min(CONFIG.maxParticles, Math.max(
        small ? CONFIG.minSmallParticles : CONFIG.minDesktopParticles,
        Math.round(width * height * (small ? CONFIG.smallDensity : CONFIG.particleDensity))));
      while (nodes.length > count) nodes.pop();
      for (const node of nodes) {
        node.x *= width / oldWidth;
        node.y *= height / oldHeight;
      }
      while (nodes.length < count) {
        const angle = Math.random() * TAU;
        const speed = CONFIG.driftSpeed * (0.45 + Math.random() * 0.9);
        nodes.push({ x: Math.random() * width, y: Math.random() * height,
          vx: Math.cos(angle) * speed, vy: Math.sin(angle) * speed,
          radius: 0.8 + Math.random(), depth: 0.5 + Math.random() * 0.5,
          links: 0 });
      }
      packets.length = 0;
      buildTopology();
      draw();
    }

    function buildTopology() {
      edges.length = 0;
      buckets.clear();
      const cell = CONFIG.connectionDistance;
      for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        node.links = 0;
        const key = (Math.floor(node.x / cell)) + ":" + (Math.floor(node.y / cell));
        let bucket = buckets.get(key);
        if (!bucket) { bucket = []; buckets.set(key, bucket); }
        bucket.push(i);
      }
      const maxDistanceSq = cell * cell;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        if (a.links >= CONFIG.maxConnectionsPerNode) continue;
        const cx = Math.floor(a.x / cell), cy = Math.floor(a.y / cell);
        for (let y = cy - 1; y <= cy + 1; y++) {
          for (let x = cx - 1; x <= cx + 1; x++) {
            const bucket = buckets.get(x + ":" + y);
            if (!bucket) continue;
            for (const j of bucket) {
              if (j <= i || a.links >= CONFIG.maxConnectionsPerNode) continue;
              const b = nodes[j];
              if (b.links >= CONFIG.maxConnectionsPerNode) continue;
              const dx = a.x - b.x, dy = a.y - b.y;
              if (dx * dx + dy * dy >= maxDistanceSq) continue;
              edges.push({ a, b });
              a.links++; b.links++;
            }
          }
        }
      }
    }

    function update(dt) {
      elapsed += dt;
      const easing = Math.min(1, dt * 2.5);
      parallaxX += (pointerX - parallaxX) * easing;
      parallaxY += (pointerY - parallaxY) * easing;
      topologyTime += dt;
      for (const node of nodes) {
        node.x += node.vx * dt;
        node.y += node.vy * dt;
        if (node.x < 0 || node.x > width) { node.vx *= -1; node.x = Math.max(0, Math.min(width, node.x)); }
        if (node.y < 0 || node.y > height) { node.vy *= -1; node.y = Math.max(0, Math.min(height, node.y)); }
      }
      if (topologyTime >= CONFIG.topologyInterval) {
        topologyTime = 0;
        buildTopology();
      }
      packetIn -= dt;
      if (packetIn <= 0) {
        packetIn = 1 / CONFIG.packetFrequency * (0.65 + Math.random() * 0.9);
        if (packets.length < CONFIG.maxPackets && edges.length) {
          packets.push({ edge: edges[Math.floor(Math.random() * edges.length)], progress: 0 });
        }
      }
      for (let i = packets.length - 1; i >= 0; i--) {
        packets[i].progress += dt * CONFIG.packetSpeed;
        if (packets[i].progress >= 1) packets.splice(i, 1);
      }
    }

    function draw() {
      ctx.clearRect(0, 0, width, height);
      // Large, faint arcs give the network a horizon without competing with the form.
      ctx.lineWidth = 1;
      for (let i = 0; i < 3; i++) {
        const spread = 0.42 + i * 0.16;
        const centerX = width * 0.5 + parallaxX * (4 + i * 3);
        const centerY = height * 1.08 + parallaxY * (3 + i * 2);
        ctx.beginPath();
        ctx.ellipse(centerX, centerY, width * spread, height * (0.27 + i * 0.12), 0, Math.PI, TAU);
        ctx.strokeStyle = "#5bcce0";
        ctx.globalAlpha = 0.025 + i * 0.008;
        ctx.stroke();
      }
      if (lightSprite) {
        const lightSize = Math.min(540, Math.max(320, width * 0.38));
        for (const light of lights) {
          const t = elapsed / 43 + light.phase;
          const x = width * light.x + Math.sin(t) * 65 + parallaxX * 18 * light.depth;
          const y = height * light.y + Math.cos(t * 0.8) * 45 + parallaxY * 18 * light.depth;
          const size = lightSize * light.scale;
          ctx.globalAlpha = 0.14 + Math.sin(t * 0.7) * 0.018;
          ctx.drawImage(lightSprite, Math.round(x - size / 2), Math.round(y - size / 2), size, size);
        }
      }
      ctx.lineWidth = 1;
      ctx.strokeStyle = "#70c9df";
      const maxDistance = CONFIG.connectionDistance;
      for (const edge of edges) {
        const dx = edge.a.x - edge.b.x, dy = edge.a.y - edge.b.y;
        const fade = Math.max(0, 1 - Math.hypot(dx, dy) / maxDistance);
        if (!fade) continue;
        ctx.globalAlpha = CONFIG.lineOpacity * fade * Math.min(edge.a.depth, edge.b.depth);
        const depth = Math.min(edge.a.depth, edge.b.depth);
        const offsetX = parallaxX * 7 * depth, offsetY = parallaxY * 7 * depth;
        ctx.beginPath(); ctx.moveTo(edge.a.x + offsetX, edge.a.y + offsetY);
        ctx.lineTo(edge.b.x + offsetX, edge.b.y + offsetY); ctx.stroke();
      }
      ctx.fillStyle = "#8adce9";
      for (const node of nodes) {
        ctx.globalAlpha = CONFIG.nodeOpacity * node.depth;
        const x = node.x + parallaxX * 7 * node.depth;
        const y = node.y + parallaxY * 7 * node.depth;
        if (nodeSprite) ctx.drawImage(nodeSprite, Math.round(x - 8), Math.round(y - 8), 16, 16);
        ctx.beginPath(); ctx.arc(x, y, node.radius, 0, TAU); ctx.fill();
      }
      ctx.fillStyle = "#9cebf4";
      for (const packet of packets) {
        const { a, b } = packet.edge;
        const fade = Math.sin(packet.progress * Math.PI);
        ctx.globalAlpha = 0.28 * fade;
        ctx.beginPath();
        ctx.arc(a.x + (b.x - a.x) * packet.progress,
          a.y + (b.y - a.y) * packet.progress, 1.7, 0, TAU);
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    }

    function stop() {
      if (frame) global.cancelAnimationFrame(frame);
      frame = 0;
      lastTime = 0;
    }
    function tick(timestamp) {
      frame = 0;
      if (destroyed || document.hidden || motion.matches) return;
      if (!lastTime) lastTime = timestamp;
      const since = Math.min((timestamp - lastTime) / 1000, CONFIG.maxFrameDelta);
      if (timestamp - lastTime >= 1000 / CONFIG.frameRateTarget) {
        lastTime = timestamp;
        update(since);
        draw();
      }
      frame = global.requestAnimationFrame(tick);
    }
    function start() {
      stop();
      if (!destroyed && !document.hidden && !motion.matches) frame = global.requestAnimationFrame(tick);
    }
    function onVisibility() { if (document.hidden) stop(); else start(); }
    function onMotion() { if (motion.matches) { stop(); draw(); } else start(); }
    function onResize() {
      global.clearTimeout(resizeTimer);
      resizeTimer = global.setTimeout(resize, 100);
    }
    function onPointerMove(event) {
      if (event.pointerType && event.pointerType !== "mouse") return;
      pointerX = event.clientX / Math.max(1, width) * 2 - 1;
      pointerY = event.clientY / Math.max(1, height) * 2 - 1;
    }
    function destroy() {
      if (destroyed) return;
      destroyed = true;
      stop();
      global.clearTimeout(resizeTimer);
      global.removeEventListener("resize", onResize);
      global.removeEventListener("pointermove", onPointerMove);
      document.removeEventListener("visibilitychange", onVisibility);
      motion.removeEventListener("change", onMotion);
      global.removeEventListener("pagehide", onPageHide);
      global.removeEventListener("pageshow", onPageShow);
      if (active === api) active = null;
    }
    function onPageHide() { stop(); }
    function onPageShow(event) { if (event.persisted) { resize(); start(); } }
    const api = { destroy };
    active = api;
    global.addEventListener("resize", onResize);
    global.addEventListener("pointermove", onPointerMove, { passive: true });
    document.addEventListener("visibilitychange", onVisibility);
    motion.addEventListener("change", onMotion);
    global.addEventListener("pagehide", onPageHide);
    global.addEventListener("pageshow", onPageShow);
    resize();
    start();
    return api;
  }

  function initLoginMotion() {
    const reducedMotion = global.matchMedia("(prefers-reduced-motion: reduce)");
    if (reducedMotion.matches) return;

    document.querySelectorAll("[data-login-reveal]").forEach((element) => {
      const label = element.textContent;
      const accessibleText = document.createElement("span");
      accessibleText.className = "login-sr-only";
      accessibleText.textContent = label;
      element.textContent = "";
      element.appendChild(accessibleText);
      const visual = document.createElement("span");
      visual.setAttribute("aria-hidden", "true");
      let index = 0;
      for (const token of label.match(/\S+|\s+/g) || []) {
        if (/^\s+$/.test(token)) { visual.appendChild(document.createTextNode(token)); continue; }
        const word = document.createElement("span");
        word.className = "login-reveal-word";
        const characters = typeof Intl.Segmenter === "function"
          ? Array.from(new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(token), part => part.segment)
          : Array.from(token);
        for (const character of characters) {
          const span = document.createElement("span");
          span.className = "login-reveal-letter";
          span.style.animationDelay = `${180 + index++ * (element.tagName === "H1" ? 36 : 15)}ms`;
          span.textContent = character;
          word.appendChild(span);
        }
        visual.appendChild(word);
      }
      element.appendChild(visual);
    });

    const input = document.getElementById("username");
    const layer = document.querySelector(".username-echo-layer");
    if (!input || !layer) return;
    const measure = document.createElement("canvas").getContext("2d");
    if (!measure) return;
    input.addEventListener("input", (event) => {
      if (reducedMotion.matches || event.isComposing || event.inputType !== "insertText" ||
          !event.data || Array.from(event.data).length !== 1) return;
      const caret = input.selectionStart;
      if (caret === null) return;
      const character = event.data;
      const prefix = input.value.slice(0, caret - character.length);
      const style = global.getComputedStyle(input);
      measure.font = style.font;
      const spacing = parseFloat(style.letterSpacing) || 0;
      const x = input.offsetLeft + parseFloat(style.borderLeftWidth) +
        parseFloat(style.paddingLeft) + measure.measureText(prefix).width +
        Array.from(prefix).length * spacing - input.scrollLeft;
      const echo = document.createElement("span");
      echo.className = "username-echo";
      echo.textContent = character;
      echo.style.font = style.font;
      echo.style.left = `${x}px`;
      echo.style.top = `${input.offsetTop + input.offsetHeight / 2}px`;
      layer.appendChild(echo);
      echo.addEventListener("animationend", () => echo.remove(), { once: true });
      global.setTimeout(() => echo.remove(), 500);
    });
  }

  global.SOCAmbientBG = { init, destroy() { if (active) active.destroy(); } };
  initLoginMotion();
  init();
})(window);
