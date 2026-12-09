/* Decorative SOC hero simulation. No alert or detection data is read from the API.
   Customize CONFIG below; init(canvas) returns { destroy() } for page integrations. */
(function (global) {
  "use strict";

  const CONFIG = Object.freeze({
    colors: { navy: "#0c1421", grid: "#5bd8e8", cyan: "#5bd8e8",
      blue: "#4a90d9", crimson: "#ff5b78", amber: "#ffbd77", emerald: "#8fd694" },
    opacity: { grid: 0.09, mesh: 0.15, node: 0.48, shield: 0.42,
      sweep: 0.075, threat: 0.68, effect: 0.58 },
    nodeDensity: 0.023, minNodes: 7, maxNodes: 13, maxConnections: 22,
    maxThreats: 2, maxEffects: 6,
    spawnInitialSeconds: 1.5, spawnMinSeconds: 3, spawnMaxSeconds: 5,
    threatSpeed: 38, counterSpeed: 250, detectionDelaySeconds: 0.23,
    sweepSeconds: 15, maxFrameDeltaSeconds: 0.05, frameSeconds: 1 / 60,
    maxPixelRatio: 2, // Set higher for sharper 4K/Retina output at greater GPU cost.
  });
  const TAU = Math.PI * 2;
  let active = null;

  function init(canvas) {
    if (active) active.destroy(); // Reinitialization never leaves a second loop running.
    if (!canvas || !canvas.getContext) return { destroy() {} };
    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return { destroy() {} };

    const motion = global.matchMedia("(prefers-reduced-motion: reduce)");
    const nodes = [], connections = [], threats = [], effects = [];
    let width = 1, height = 1, cx = 0, cy = 0, detectionRadius = 1, shieldRadius = 1;
    let sweep = -Math.PI / 2, spawnIn = CONFIG.spawnInitialSeconds, sceneTime = 0;
    let frame = 0, lastTime = 0, accumulator = 0, destroyed = false;

    function randomSpawnDelay() {
      return CONFIG.spawnMinSeconds + Math.random() * (CONFIG.spawnMaxSeconds - CONFIG.spawnMinSeconds);
    }

    function buildNetwork() {
      nodes.length = 0;
      connections.length = 0;
      const count = Math.max(CONFIG.minNodes, Math.min(CONFIG.maxNodes,
        Math.round(Math.sqrt(width * height) * CONFIG.nodeDensity)));
      for (let i = 0; i < count; i++) {
        const ring = i % 3 === 0 ? 0.79 : 1.13;
        nodes.push({ angle: -Math.PI / 2 + i * TAU / count,
          radius: detectionRadius * ring, phase: i * 1.71, x: 0, y: 0 });
      }
      for (let i = 0; i < count && connections.length < CONFIG.maxConnections; i++) {
        connections.push([i, (i + 1) % count]);
        if (i % 3 === 0 && connections.length < CONFIG.maxConnections) {
          connections.push([i, (i + 2) % count]);
        }
      }
      placeNodes(0);
    }

    function placeNodes(time) {
      for (const node of nodes) {
        const drift = motion.matches ? 0 : Math.sin(time * 0.37 + node.phase) * 2;
        node.x = cx + Math.cos(node.angle) * (node.radius + drift);
        node.y = cy + Math.sin(node.angle) * (node.radius + drift);
      }
    }

    function resize() {
      if (destroyed) return;
      const rect = canvas.getBoundingClientRect();
      const nextWidth = Math.max(1, rect.width), nextHeight = Math.max(1, rect.height);
      const oldCx = cx, oldCy = cy, oldRadius = detectionRadius;
      width = nextWidth; height = nextHeight;
      cx = width * (width < 600 ? 0.62 : 0.65);
      cy = height * 0.5;
      detectionRadius = Math.min(height * 0.34, width * 0.22, 105);
      shieldRadius = Math.max(17, Math.min(38, detectionRadius * 0.42));
      const ratio = Math.min(global.devicePixelRatio || 1, CONFIG.maxPixelRatio);
      canvas.width = Math.round(width * ratio);
      canvas.height = Math.round(height * ratio);
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0); // Reset, never accumulate scaling.

      if (oldRadius > 1) {
        const scale = detectionRadius / oldRadius;
        for (const threat of threats) {
          threat.x = cx + (threat.x - oldCx) * scale;
          threat.y = cy + (threat.y - oldCy) * scale;
          // A pending counter-pulse is recalculated against the resized shield.
          if (threat.state === "intercepted") continue;
          const angle = Math.atan2(cy - threat.y, cx - threat.x);
          threat.vx = Math.cos(angle) * CONFIG.threatSpeed;
          threat.vy = Math.sin(angle) * CONFIG.threatSpeed;
          if (threat.pulse) {
            threat.pulse = null;
            threat.state = "detected";
            threat.age = CONFIG.detectionDelaySeconds;
          }
        }
        for (const effect of effects) {
          effect.x = cx + (effect.x - oldCx) * scale;
          effect.y = cy + (effect.y - oldCy) * scale;
        }
      }
      buildNetwork();
      placeNodes(sceneTime);
      for (const threat of threats) {
        if (threat.state === "detected") threat.nearest = nearestNode(threat.x, threat.y);
      }
      draw();
    }

    function spawnThreat() {
      if (threats.length >= CONFIG.maxThreats) return;
      let x = 0, y = 0;
      for (let attempt = 0; attempt < 12; attempt++) {
        const edge = Math.floor(Math.random() * 4);
        x = edge === 0 ? 0 : edge === 1 ? width : Math.random() * width;
        y = edge === 2 ? 0 : edge === 3 ? height : Math.random() * height;
        if (Math.hypot(x - cx, y - cy) > detectionRadius + 14) break;
      }
      const angle = Math.atan2(cy - y, cx - x);
      threats.push({ x, y, vx: Math.cos(angle) * CONFIG.threatSpeed,
        vy: Math.sin(angle) * CONFIG.threatSpeed, state: "incoming",
        age: 0, nearest: 0, pulse: null });
    }

    function nearestNode(x, y) {
      let nearest = 0, best = Infinity;
      for (let i = 0; i < nodes.length; i++) {
        const dx = x - nodes[i].x, dy = y - nodes[i].y;
        const d = dx * dx + dy * dy;
        if (d < best) { best = d; nearest = i; }
      }
      return nearest;
    }

    function launchCounter(threat) {
      const dx = threat.x - cx, dy = threat.y - cy;
      const distance = Math.hypot(dx, dy) || 1;
      const ux = dx / distance, uy = dy / distance;
      const angle = Math.atan2(dy, dx);
      const normalBase = -Math.PI / 3;
      const normal = normalBase + Math.round((angle - normalBase) / (Math.PI / 3)) * (Math.PI / 3);
      const launchRadius = shieldRadius * Math.cos(Math.PI / 6) / Math.cos(angle - normal);
      const travel = Math.max(0, (distance - launchRadius) /
        (CONFIG.counterSpeed + CONFIG.threatSpeed));
      // The target advances toward the core during flight; the two paths meet.
      threat.pulse = { x: cx + ux * launchRadius, y: cy + uy * launchRadius,
        vx: ux * CONFIG.counterSpeed, vy: uy * CONFIG.counterSpeed,
        remaining: travel };
    }

    function mitigate(threat) {
      threat.state = "intercepted";
      threat.pulse = null;
      if (effects.length >= CONFIG.maxEffects) effects.shift();
      effects.push({ x: threat.x, y: threat.y, age: 0 });
    }

    function update(dt) {
      sceneTime += dt;
      sweep = (sweep + dt * TAU / CONFIG.sweepSeconds) % TAU;
      placeNodes(sceneTime);
      spawnIn -= dt;
      if (spawnIn <= 0) { spawnThreat(); spawnIn = randomSpawnDelay(); }
      for (let i = threats.length - 1; i >= 0; i--) {
        const threat = threats[i];
        threat.age += dt;
        if (threat.state === "incoming" || threat.state === "detected") {
          threat.x += threat.vx * dt;
          threat.y += threat.vy * dt;
          const after = Math.hypot(threat.x - cx, threat.y - cy);
          if (threat.state === "incoming" && after <= detectionRadius) {
            // Motion is radial. Projection marks the boundary crossing exactly;
            // it also recovers a threat moved inside the boundary by a resize.
            const scale = detectionRadius / (after || 1);
            threat.x = cx + (threat.x - cx) * scale;
            threat.y = cy + (threat.y - cy) * scale;
            threat.state = "detected";
            threat.age = 0;
            threat.nearest = nearestNode(threat.x, threat.y);
          }
          let launched = false;
          if (threat.state === "detected" && !threat.pulse &&
              threat.age >= CONFIG.detectionDelaySeconds) {
            launchCounter(threat);
            launched = true;
          }
          if (threat.pulse && !launched) {
            const pulse = threat.pulse;
            pulse.x += pulse.vx * dt;
            pulse.y += pulse.vy * dt;
            pulse.remaining -= dt;
            if (pulse.remaining <= 0) mitigate(threat);
          }
          // Geometry can shrink during a resize. Keep mitigation outside the shield.
          if (threat.state === "detected" &&
              Math.hypot(threat.x - cx, threat.y - cy) <= shieldRadius + 7) mitigate(threat);
        } else if (threat.state === "intercepted") {
          threat.state = "mitigated";
          threat.age = 0;
        } else if (threat.state === "mitigated" && threat.age > 0.8) {
          threat.state = "removed";
        }
        if (threat.state === "removed") threats.splice(i, 1);
      }
      for (let i = effects.length - 1; i >= 0; i--) {
        effects[i].age += dt;
        if (effects[i].age > 0.9) effects.splice(i, 1);
      }
    }

    function circle(x, y, radius) {
      ctx.beginPath(); ctx.arc(x, y, radius, 0, TAU); ctx.stroke();
    }

    function draw() {
      ctx.clearRect(0, 0, width, height);
      ctx.lineWidth = 1;
      ctx.strokeStyle = CONFIG.colors.grid;
      ctx.globalAlpha = CONFIG.opacity.grid;
      for (let ring = 1; ring <= 2; ring++) circle(cx, cy, detectionRadius * ring / 2);
      for (let i = 0; i < 8; i++) {
        const a = i * TAU / 8;
        ctx.beginPath(); ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(a) * detectionRadius * 1.3,
          cy + Math.sin(a) * detectionRadius * 1.3); ctx.stroke();
      }
      if (!motion.matches) {
        ctx.fillStyle = CONFIG.colors.cyan;
        ctx.globalAlpha = CONFIG.opacity.sweep;
        ctx.beginPath(); ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, detectionRadius, sweep - 0.42, sweep); ctx.closePath(); ctx.fill();
        ctx.globalAlpha = 0.17;
        ctx.beginPath(); ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(sweep) * detectionRadius,
          cy + Math.sin(sweep) * detectionRadius); ctx.stroke();
      }
      ctx.strokeStyle = CONFIG.colors.blue;
      ctx.globalAlpha = CONFIG.opacity.mesh;
      for (const pair of connections) {
        const a = nodes[pair[0]], b = nodes[pair[1]];
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
      if (!motion.matches && connections.length) {
        // One quiet data pulse at a time; the mesh stays readable behind text.
        const path = connections[Math.floor(sceneTime * 0.48) % connections.length];
        const a = nodes[path[0]], b = nodes[path[1]], t = (sceneTime * 0.48) % 1;
        ctx.fillStyle = CONFIG.colors.cyan;
        ctx.globalAlpha = 0.24;
        ctx.beginPath(); ctx.arc(a.x + (b.x - a.x) * t,
          a.y + (b.y - a.y) * t, 1.4, 0, TAU); ctx.fill();
      }
      ctx.fillStyle = CONFIG.colors.cyan;
      ctx.globalAlpha = CONFIG.opacity.node;
      for (const node of nodes) {
        ctx.beginPath(); ctx.arc(node.x, node.y, 2, 0, TAU); ctx.fill();
      }
      ctx.strokeStyle = CONFIG.colors.cyan;
      ctx.globalAlpha = CONFIG.opacity.shield;
      ctx.beginPath();
      for (let i = 0; i <= 6; i++) {
        const angle = -Math.PI / 2 + i * TAU / 6;
        const x = cx + Math.cos(angle) * shieldRadius, y = cy + Math.sin(angle) * shieldRadius;
        if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y);
      }
      ctx.stroke();
      if (!motion.matches) {
        ctx.globalAlpha = 0.07 + 0.04 * Math.sin(sceneTime * 1.2);
        circle(cx, cy, shieldRadius + 4);
      }
      ctx.fillStyle = CONFIG.colors.cyan;
      ctx.globalAlpha = 0.43;
      ctx.beginPath(); ctx.arc(cx, cy, 3.5, 0, TAU); ctx.fill();

      for (const threat of threats) {
        if (threat.state !== "incoming" && threat.state !== "detected") continue;
        ctx.strokeStyle = CONFIG.colors.crimson;
        ctx.globalAlpha = CONFIG.opacity.threat * 0.42;
        ctx.beginPath(); ctx.moveTo(threat.x, threat.y);
        ctx.lineTo(threat.x - threat.vx * 0.25, threat.y - threat.vy * 0.25); ctx.stroke();
        ctx.fillStyle = CONFIG.colors.crimson;
        ctx.globalAlpha = CONFIG.opacity.threat;
        ctx.beginPath(); ctx.arc(threat.x, threat.y, 2.3, 0, TAU); ctx.fill();
        if (threat.state === "detected") {
          ctx.strokeStyle = CONFIG.colors.amber;
          ctx.globalAlpha = Math.max(0, 0.44 - threat.age * 0.35);
          circle(threat.x, threat.y, 7);
          const node = nodes[threat.nearest];
          if (node) {
            ctx.setLineDash([3, 5]);
            ctx.beginPath(); ctx.moveTo(node.x, node.y);
            ctx.lineTo(threat.x, threat.y); ctx.stroke();
            ctx.setLineDash([]);
          }
          if (threat.pulse) {
            ctx.fillStyle = CONFIG.colors.cyan;
            ctx.globalAlpha = 0.7;
            ctx.beginPath(); ctx.arc(threat.pulse.x, threat.pulse.y, 2.4, 0, TAU); ctx.fill();
          }
        }
      }
      for (const effect of effects) {
        const fade = 1 - effect.age / 0.9;
        ctx.strokeStyle = CONFIG.colors.emerald;
        ctx.globalAlpha = CONFIG.opacity.effect * fade;
        circle(effect.x, effect.y, 4 + effect.age * 22);
        // Three tiny fragments replace the disappearing crimson trail.
        ctx.fillStyle = CONFIG.colors.emerald;
        ctx.globalAlpha = 0.28 * fade;
        for (let i = 0; i < 3; i++) {
          const angle = i * TAU / 3 + 0.4;
          const distance = 3 + effect.age * 13;
          ctx.beginPath();
          ctx.arc(effect.x + Math.cos(angle) * distance,
            effect.y + Math.sin(angle) * distance, 1, 0, TAU); ctx.fill();
        }
        ctx.fillStyle = CONFIG.colors.emerald;
        ctx.globalAlpha = 0.4 * fade;
        ctx.font = "9px Segoe UI, sans-serif";
        ctx.fillText("THREAT MITIGATED", Math.min(effect.x + 10, width - 95),
          Math.max(13, Math.min(effect.y - 10, height - 6)));
      }
      ctx.globalAlpha = 1;
    }

    function tick(now) {
      frame = 0;
      if (destroyed || motion.matches || document.hidden) return;
      if (!lastTime) lastTime = now;
      const elapsed = Math.min((now - lastTime) / 1000, CONFIG.maxFrameDeltaSeconds);
      lastTime = now;
      accumulator += elapsed;
      if (accumulator >= CONFIG.frameSeconds - 0.001) {
        update(accumulator);
        draw();
        accumulator = 0;
      }
      frame = global.requestAnimationFrame(tick);
    }

    function stop() {
      if (frame) global.cancelAnimationFrame(frame);
      frame = 0; lastTime = 0; accumulator = 0;
    }
    function start() {
      if (destroyed || frame || motion.matches || document.hidden) return;
      lastTime = 0;
      frame = global.requestAnimationFrame(tick);
    }
    function onVisibility() { if (document.hidden) stop(); else start(); }
    function onMotion() {
      if (motion.matches) {
        stop(); threats.length = 0; effects.length = 0;
        spawnIn = CONFIG.spawnInitialSeconds;
        placeNodes(0); draw();
      } else { placeNodes(sceneTime); start(); }
    }

    const observer = global.ResizeObserver ? new global.ResizeObserver(resize) : null;
    if (observer) observer.observe(canvas);
    else global.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", onVisibility);
    motion.addEventListener("change", onMotion);
    resize();
    start();
    const handle = { destroy() {
      if (destroyed) return;
      destroyed = true;
      stop();
      if (observer) observer.disconnect();
      else global.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibility);
      motion.removeEventListener("change", onMotion);
      if (active === handle) active = null;
    } };
    active = handle;
    return handle;
  }

  global.SOCDefenseBG = { init, CONFIG };
})(window);
