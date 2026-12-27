const API_BASE = document.querySelector('meta[name="threatlens-api-base"]')?.content || '';

    async function checkBackendHealth() {
      const label = document.getElementById("backendStatusLabel");
      if (!label) return;
      try {
        const response = await fetch(API_BASE + "/health", { method: "GET", cache: "no-store" });
        if (!response.ok) throw new Error("API health check failed");
        const health = await response.json();
        label.textContent = "API Online • " + (health.version || "ready");
        label.className = "text-xs font-medium text-emerald-400 tracking-wide";
      } catch (error) {
        label.textContent = "API Unavailable";
        label.className = "text-xs font-medium text-rose-400 tracking-wide";
      }
    }
    checkBackendHealth();
    const canvas = document.getElementById('bgCanvas');
    const ctx = canvas.getContext('2d');
    let width = 0, height = 0;
    let dpr = window.devicePixelRatio || 1;

    function resizeCanvas() {
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      canvas.style.width = width + 'px';
      canvas.style.height = height + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);

    const particles = [];
    const shockwaves = [];
    const dataPackets = [];
    const ambientHexes = [];

    const PARTICLE_COUNT = Math.min(width < 768 ? 55 : 110, 130);
    const HEX_SYMBOLS = ["0x00", "0xFF", "MZ", "PE", "NOP", "7F", "E8", "CC", "55", "89", "C3", "RET", "JMP", "XOR"];

    for (let i = 0; i < 30; i++) {
      ambientHexes.push({
        x: Math.random() * width,
        y: Math.random() * height,
        text: HEX_SYMBOLS[Math.floor(Math.random() * HEX_SYMBOLS.length)],
        vy: (Math.random() * 0.35) + 0.15,
        alpha: Math.random() * 0.22 + 0.08,
        size: Math.floor(Math.random() * 3) + 10
      });
    }

    class Particle {
      constructor() {
        this.x = Math.random() * width;
        this.y = Math.random() * height;
        this.originX = this.x;
        this.originY = this.y;
        this.vx = (Math.random() - 0.5) * 0.75;
        this.vy = (Math.random() - 0.5) * 0.75;
        this.radius = Math.random() * 2.2 + 1.2;
        this.isHub = Math.random() > 0.85;
      }
      update() {
        this.x += this.vx;
        this.y += this.vy;

        if (this.x < 0 || this.x > width) this.vx *= -1;
        if (this.y < 0 || this.y > height) this.vy *= -1;

        const dx = mouseX - this.x;
        const dy = mouseY - this.y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        const maxDist = 200;

        if (dist < maxDist && dist > 0) {
          const force = (1 - dist / maxDist) * 3.5;
          this.x -= (dx / dist) * force;
          this.y -= (dy / dist) * force;
        }
      }
      draw() {
        ctx.beginPath();
        ctx.arc(this.x, this.y, this.isHub ? this.radius * 1.8 : this.radius, 0, Math.PI * 2);
        if (this.isHub) {
          ctx.fillStyle = 'rgba(56, 189, 248, 1)';
          ctx.shadowColor = 'rgba(56, 189, 248, 0.9)';
          ctx.shadowBlur = 12;
        } else {
          ctx.fillStyle = 'rgba(129, 140, 248, 0.7)';
          ctx.shadowBlur = 0;
        }
        ctx.fill();
        ctx.shadowBlur = 0;
      }
    }

    class DataPacket {
      constructor(p1, p2) {
        this.p1 = p1;
        this.p2 = p2;
        this.progress = 0;
        this.speed = Math.random() * 0.025 + 0.015;
      }
      update() {
        this.progress += this.speed;
      }
      draw() {
        const cx = this.p1.x + (this.p2.x - this.p1.x) * this.progress;
        const cy = this.p1.y + (this.p2.y - this.p1.y) * this.progress;
        ctx.beginPath();
        ctx.arc(cx, cy, 2.5, 0, Math.PI * 2);
        ctx.fillStyle = '#38bdf8';
        ctx.shadowColor = '#38bdf8';
        ctx.shadowBlur = 10;
        ctx.fill();
        ctx.shadowBlur = 0;
      }
    }

    class Shockwave {
      constructor(x, y, color = 'rgba(56, 189, 248,') {
        this.x = x;
        this.y = y;
        this.radius = 5;
        this.maxRadius = 260;
        this.opacity = 0.95;
        this.color = color;
      }
      update() {
        this.radius += 7.0;
        this.opacity -= 0.022;
      }
      draw() {
        ctx.beginPath();
        ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
        ctx.strokeStyle = `${this.color} ${Math.max(0, this.opacity)})`;
        ctx.lineWidth = 3;
        ctx.shadowColor = this.color.includes('244') ? '#f43f5e' : '#38bdf8';
        ctx.shadowBlur = 16;
        ctx.stroke();
        ctx.shadowBlur = 0;
      }
    }

    for (let i = 0; i < PARTICLE_COUNT; i++) {
      particles.push(new Particle());
    }

    let mouseX = -1000;
    let mouseY = -1000;

    function triggerShockwave(x, y, color) {
      shockwaves.push(new Shockwave(x, y, color));
    }

    window.addEventListener('click', (e) => {
      triggerShockwave(e.clientX, e.clientY, 'rgba(56, 189, 248,');
    });

    function animateBackground() {
      const bgGrad = ctx.createRadialGradient(width / 2, height / 2, 50, width / 2, height / 2, Math.max(width, height) * 0.75);
      bgGrad.addColorStop(0, '#0a1226');
      bgGrad.addColorStop(0.5, '#050a16');
      bgGrad.addColorStop(1, '#020409');
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, width, height);

      ctx.lineWidth = 0.4;
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.035)';
      const gridSize = 45;
      for (let x = 0; x < width; x += gridSize) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
        ctx.stroke();
      }
      for (let y = 0; y < height; y += gridSize) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }

      ctx.font = '10px "JetBrains Mono", monospace';
      for (let i = 0; i < ambientHexes.length; i++) {
        const h = ambientHexes[i];
        h.y += h.vy;
        if (h.y > height) {
          h.y = -20;
          h.x = Math.random() * width;
        }
        ctx.fillStyle = `rgba(56, 189, 248, ${h.alpha})`;
        ctx.fillText(h.text, h.x, h.y);
      }

      for (let i = shockwaves.length - 1; i >= 0; i--) {
        shockwaves[i].update();
        shockwaves[i].draw();
        if (shockwaves[i].opacity <= 0 || shockwaves[i].radius >= shockwaves[i].maxRadius) {
          shockwaves.splice(i, 1);
        }
      }

      for (let i = 0; i < particles.length; i++) {
        particles[i].update();
        particles[i].draw();

        for (let j = i + 1; j < particles.length; j++) {
          const dx = particles[i].x - particles[j].x;
          const dy = particles[i].y - particles[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);

          if (dist < 145) {
            ctx.beginPath();
            ctx.moveTo(particles[i].x, particles[i].y);
            ctx.lineTo(particles[j].x, particles[j].y);
            const lineAlpha = (1 - dist / 145) * (particles[i].isHub || particles[j].isHub ? 0.45 : 0.22);
            ctx.strokeStyle = `rgba(56, 189, 248, ${lineAlpha})`;
            ctx.lineWidth = particles[i].isHub || particles[j].isHub ? 1.0 : 0.6;
            ctx.stroke();

            if (Math.random() < 0.0018 && dataPackets.length < 24) {
              dataPackets.push(new DataPacket(particles[i], particles[j]));
            }
          }
        }

        const mdx = particles[i].x - mouseX;
        const mdy = particles[i].y - mouseY;
        const mdist = Math.sqrt(mdx * mdx + mdy * mdy);
        if (mdist < 190) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(mouseX, mouseY);
          const cursorLineAlpha = (1 - mdist / 190) * 0.55;
          ctx.strokeStyle = `rgba(56, 189, 248, ${cursorLineAlpha})`;
          ctx.lineWidth = 1.0;
          ctx.stroke();
        }
      }

      for (let i = dataPackets.length - 1; i >= 0; i--) {
        dataPackets[i].update();
        dataPackets[i].draw();
        if (dataPackets[i].progress >= 1) {
          dataPackets.splice(i, 1);
        }
      }

      requestAnimationFrame(animateBackground);
    }
    animateBackground();


    const spotlight = document.getElementById('cursorSpotlight');
    const dot = document.getElementById('cyberDot');
    const ring = document.getElementById('cyberRing');

    window.addEventListener('mousemove', (e) => {
      mouseX = e.clientX;
      mouseY = e.clientY;

      spotlight.style.left = `${e.clientX}px`;
      spotlight.style.top = `${e.clientY}px`;
      dot.style.left = `${e.clientX}px`;
      dot.style.top = `${e.clientY}px`;
      ring.style.left = `${e.clientX}px`;
      ring.style.top = `${e.clientY}px`;
    });

    document.querySelectorAll('.tilt-card').forEach(card => {
      card.addEventListener('mousemove', (e) => {
        const rect = card.getBoundingClientRect();
        const x = e.clientX - rect.left - rect.width / 2;
        const y = e.clientY - rect.top - rect.height / 2;
        const rotateX = (-y / (rect.height / 2)) * 3;
        const rotateY = (x / (rect.width / 2)) * 3;
        card.style.transform = `perspective(1000px) rotateX(${rotateX}deg) rotateY(${rotateY}deg) translateY(-2px)`;
      });
      card.addEventListener('mouseleave', () => {
        card.style.transform = 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0)';
      });
    });


    const CYBER_CHARS = "ABCDEF0123456789!<>-_\/[]{}—=+*^?#";

    function decryptTextAnimation(element, targetText, duration = 800) {
      const startTime = performance.now();
      const length = targetText.length;

      function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const revealedChars = Math.floor(progress * length);

        let scrambled = targetText.substring(0, revealedChars);
        for (let i = revealedChars; i < length; i++) {
          if (targetText[i] === ' ') {
            scrambled += ' ';
          } else {
            scrambled += CYBER_CHARS[Math.floor(Math.random() * CYBER_CHARS.length)];
          }
        }
        element.innerText = scrambled;

        if (progress < 1) {
          requestAnimationFrame(update);
        } else {
          element.innerText = targetText;
        }
      }
      requestAnimationFrame(update);
    }

    function animateRollingScore(finalScore, isThreat) {
      const scoreVal = document.getElementById('metricScoreValue');
      const scoreNum = document.getElementById('metricScoreNumber');
      const scoreCircle = document.getElementById('scoreCircle');

      let current = 0;
      const duration = 1200;
      const start = performance.now();

      function update(now) {
        const elapsed = now - start;
        const progress = Math.min(elapsed / duration, 1);
        const easeOut = 1 - Math.pow(1 - progress, 3);
        current = Math.round(easeOut * finalScore);

        scoreVal.innerText = `${current}%`;
        scoreNum.innerText = current;
        scoreCircle.setAttribute('stroke-dasharray', `${current}, 100`);

        if (progress < 1) {
          requestAnimationFrame(update);
        } else {
          scoreVal.innerText = `${finalScore}%`;
          scoreNum.innerText = finalScore;
          scoreCircle.setAttribute('stroke-dasharray', `${finalScore}, 100`);
        }
      }
      requestAnimationFrame(update);
    }


    const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

    function escapeHTML(value) {
      return String(value ?? "").replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]);
    }

    function handleFileSelect(e) {
      const files = e.target.files;
      updateDropZoneText(files);
      triggerShockwave(width / 2, 280, 'rgba(56, 189, 248,');
    }

    function handleDragOver(e) {
      e.preventDefault();
      document.getElementById('dropZone').classList.add('border-sky-400', 'bg-slate-900/80', 'scale-[1.01]');
    }

    function handleDragLeave(e) {
      e.preventDefault();
      document.getElementById('dropZone').classList.remove('border-sky-400', 'bg-slate-900/80', 'scale-[1.01]');
    }

    function handleDrop(e) {
      e.preventDefault();
      document.getElementById('dropZone').classList.remove('border-sky-400', 'bg-slate-900/80', 'scale-[1.01]');
      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        document.getElementById('fileInput').files = e.dataTransfer.files;
        updateDropZoneText(e.dataTransfer.files);
        triggerShockwave(e.clientX, e.clientY, 'rgba(56, 189, 248,');
      }
    }

    function updateDropZoneText(files) {
      if (!files || files.length === 0) return;
      if (files.length === 1) {
        document.getElementById('dropTitle').innerHTML = `Selected: <span class="text-sky-400 font-mono">${escapeHTML(files[0].name)}</span>`;
        document.getElementById('dropSubtitle').innerText = `${(files[0].size / 1024).toFixed(1)} KB • Ready for neural triage`;
      } else {
        document.getElementById('dropTitle').innerHTML = `Batch Selected: <span class="text-sky-400 font-mono">${files.length} Files</span>`;
        document.getElementById('dropSubtitle').innerText = `Batch ready for sequential inspection`;
      }
    }

    let lastAnalysisData = null;

    function exportIncidentReport() {
      if (!lastAnalysisData) {
        alert("Run a scan before exporting an incident report.");
        return;
      }
      const report = {
        product: "Threat Lens",
        exported_at: new Date().toISOString(),
        disclaimer: "Static triage output. This export does not quarantine a file or isolate a host.",
        analysis: lastAnalysisData
      };
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = "threatlens-case-" + Date.now() + ".json";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objectUrl);
    }

    const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

    async function runTriage() {
      const fileInput = document.getElementById('fileInput');
      const modeSelect = document.getElementById('modeSelect');
      const loading = document.getElementById('loadingIndicator');
      const errorBanner = document.getElementById('errorBanner');
      const singleView = document.getElementById('singleFileView');
      const batchView = document.getElementById('batchView');

      const uploadNeon = document.getElementById('uploadNeonContainer');
      const dropLaser = document.getElementById('dropLaser');
      const dropScanOverlay = document.getElementById('dropScanOverlay');
      const matrixLaser = document.getElementById('matrixLaser');
      const heatmapLaser = document.getElementById('heatmapLaser');
      const matrixRadar = document.getElementById('matrixRadar');
      const heatmapRadar = document.getElementById('heatmapRadar');
      const scanBtnText = document.getElementById('scanBtnText');
      const scanBtnIcon = document.getElementById('scanBtnIcon');

      const progressBar = document.getElementById('scanProgressBar');
      const phaseBadge = document.getElementById('scanPhaseBadge');
      const stepTitle = document.getElementById('scanStepTitle');
      const stepSubtitle = document.getElementById('scanStepSubtitle');
      const stepDot1 = document.getElementById('stepDot1');
      const stepDot2 = document.getElementById('stepDot2');
      const stepDot3 = document.getElementById('stepDot3');

      errorBanner.classList.add('hidden');
      const files = fileInput.files;

      if (!files || files.length === 0) {
        errorBanner.innerText = "Please select or drop at least one target file for inspection.";
        errorBanner.classList.remove('hidden');
        return;
      }

      singleView.classList.add('hidden');
      batchView.classList.add('hidden');

      uploadNeon.classList.add('is-active');
      dropLaser.classList.remove('hidden');
      dropScanOverlay.classList.remove('hidden');
      matrixLaser.classList.remove('hidden');
      heatmapLaser.classList.remove('hidden');
      matrixRadar.classList.remove('hidden');
      heatmapRadar.classList.remove('hidden');
      loading.classList.remove('hidden');

      scanBtnText.innerText = "Scanning...";
      scanBtnIcon.classList.add('animate-spin');

      loading.scrollIntoView({ behavior: 'smooth', block: 'center' });

      triggerShockwave(width / 2, 340, 'rgba(56, 189, 248,');

      const formData = new FormData();
      formData.append('analysis_mode', modeSelect.value);

      // Call /api/analyze directly to bypass Gradio's ZeroGPU quota proxy.
      const fetchPromise = (async () => {
        if (files.length === 1) {
          formData.append('file', files[0]);
          const res = await fetch(`${API_BASE}/api/analyze`, { method: 'POST', body: formData });
          if (!res.ok) {
            const errJson = await res.json().catch(() => ({}));
            throw new Error(errJson.detail || `Server returned HTTP ${res.status}`);
          }
          return { type: 'single', data: await res.json() };
        } else {
          for (let i = 0; i < files.length; i++) {
            formData.append('files', files[i]);
          }
          const res = await fetch(`${API_BASE}/api/analyze/batch`, { method: 'POST', body: formData });
          if (!res.ok) {
            const errJson = await res.json().catch(() => ({}));
            throw new Error(errJson.detail || `Batch server returned HTTP ${res.status}`);
          }
          return { type: 'batch', data: await res.json() };
        }
      })();

      try {
        phaseBadge.innerText = "PHASE 01 // BYTE STREAM PARSING";
        stepTitle.innerText = "Extracting Raw Binary Byte Stream...";
        stepSubtitle.innerText = "Applying byte projection, media entropy, or PDF structural checks";
        progressBar.style.width = '30%';
        stepDot1.className = "px-2.5 py-1 rounded-md bg-sky-500/20 text-sky-300 border border-sky-500/40 flex items-center gap-1.5 font-semibold";
        stepDot2.className = "px-2.5 py-1 rounded-md bg-slate-800 text-slate-500 border border-slate-700/60";
        stepDot3.className = "px-2.5 py-1 rounded-md bg-slate-800 text-slate-500 border border-slate-700/60";
        await sleep(700);

        phaseBadge.innerText = "PHASE 02 // 2D SPATIAL PROJECTION";
        stepTitle.innerText = "Constructing 2D Grayscale Texture Matrix...";
        stepSubtitle.innerText = "Applying the selected vector's documented byte-projection method";
        progressBar.style.width = '68%';
        stepDot1.className = "px-2.5 py-1 rounded-md bg-slate-800 text-slate-400 border border-slate-700/60";
        stepDot2.className = "px-2.5 py-1 rounded-md bg-sky-500/20 text-sky-300 border border-sky-500/40 flex items-center gap-1.5 font-semibold";
        triggerShockwave(width / 2, 450, 'rgba(99, 102, 241,');
        await sleep(700);

        phaseBadge.innerText = "PHASE 03 // CONVOLUTIONAL INFERENCE";
        stepTitle.innerText = "Evaluating Convolutional Layer4 Activations...";
        stepSubtitle.innerText = "Generating vector-specific evidence and analyst guidance";
        progressBar.style.width = '96%';
        stepDot2.className = "px-2.5 py-1 rounded-md bg-slate-800 text-slate-400 border border-slate-700/60";
        stepDot3.className = "px-2.5 py-1 rounded-md bg-sky-500/20 text-sky-300 border border-sky-500/40 flex items-center gap-1.5 font-semibold";
        await sleep(700);

        const result = await fetchPromise;

        progressBar.style.width = '100%';
        await sleep(200);

        if (result.type === 'single') {
          renderSingleView(result.data, files[0]);
          singleView.classList.remove('hidden');
          batchView.classList.add('hidden');
          document.getElementById('verdictNeonContainer').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        } else {
          renderBatchView(result.data);
          singleView.classList.add('hidden');
          batchView.classList.remove('hidden');
          document.getElementById('batchView').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }

      } catch (err) {
        errorBanner.innerText = `Triage Fault: ${err.message}`;
        errorBanner.classList.remove('hidden');
      } finally {
        uploadNeon.classList.remove('is-active');
        dropLaser.classList.add('hidden');
        dropScanOverlay.classList.add('hidden');
        matrixLaser.classList.add('hidden');
        heatmapLaser.classList.add('hidden');
        matrixRadar.classList.add('hidden');
        heatmapRadar.classList.add('hidden');
        loading.classList.add('hidden');
        scanBtnText.innerText = "Scan File";
        scanBtnIcon.classList.remove('animate-spin');
      }
    }


    function renderSingleView(data, uploadedFile) {
      lastAnalysisData = data;
      const isExec = data.threat_vector && data.threat_vector.includes("Executable");
      const risk = String(data.risk_level || 'UNKNOWN').toUpperCase();
      const verdict = String(data.verdict || 'UNKNOWN');
      const isCritical = risk === 'CRITICAL' || risk === 'HIGH' || verdict.includes('MALICIOUS');
      const isSuspicious = risk === 'MEDIUM' || verdict.includes('SUSPICIOUS');
      const isClean = data.automatic_release_eligible === true &&
        data.triage_status === 'NO_CONFIGURED_INDICATORS' && risk === 'LOW';
      const isUnknown = !isCritical && !isSuspicious && !isClean;

      document.getElementById('incidentId').innerText = `Incident ID: #IR-${Math.floor(10000 + Math.random() * 90000)}-X`;

      const neonContainer = document.getElementById('verdictNeonContainer');
      const card = document.getElementById('verdictCard');
      const glow = document.getElementById('ambientGlow');
      const iconBox = document.getElementById('verdictIconContainer');
      const icon = document.getElementById('verdictIcon');
      const title = document.getElementById('verdictTitle');
      const category = document.getElementById('verdictCategory');
      const badge = document.getElementById('verdictActionBadge');
      const scoreCircle = document.getElementById('scoreCircle');
      const scoreVal = document.getElementById('metricScoreValue');
      const scoreLabel = document.getElementById('metricScoreLabel');

      const pClean = document.getElementById('pillClean');
      const pSusp = document.getElementById('pillSuspicious');
      const pThreat = document.getElementById('pillThreat');
      pClean.className = "px-3 py-1.5 rounded-lg text-xs font-medium text-slate-400";
      pSusp.className = "px-3 py-1.5 rounded-lg text-xs font-medium text-slate-400";
      pThreat.className = "px-3 py-1.5 rounded-lg text-xs font-medium text-slate-400";

      neonContainer.className = "neon-border-box p-[1.5px] rounded-2xl shadow-2xl tilt-card animate-reveal";

      const vignette = document.getElementById('threatVignette');

      if (isCritical) {
        neonContainer.classList.add('is-threat');
        card.className = "neon-inner-content rounded-2xl border border-rose-500/30 bg-slate-900/70 backdrop-blur-2xl p-8 md:p-10 relative overflow-hidden transition-all duration-500";
        glow.className = "absolute -right-20 -top-20 w-80 h-80 bg-rose-500/15 rounded-full blur-3xl pointer-events-none";
        iconBox.className = "w-14 h-14 rounded-2xl bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-500 shadow-[0_0_24px_rgba(244,63,94,0.3)] shrink-0";
        icon.innerText = "warning";
        title.className = "text-2xl sm:text-3xl font-bold text-rose-400 tracking-tight mt-0.5";
        title.innerText = "HIGH-RISK SIGNAL DETECTED";
        category.className = "text-xs font-semibold tracking-wider uppercase text-rose-400";
        badge.className = "px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 text-[11px] font-medium border border-rose-500/30";
        badge.innerText = "High Risk — Review";
        pThreat.className = "px-3 py-1.5 rounded-lg text-xs font-semibold bg-rose-500 text-white shadow-[0_0_12px_rgba(244,63,94,0.45)]";

        scoreCircle.setAttribute('stroke', '#f43f5e');
        scoreVal.className = "text-2xl font-bold text-rose-400 font-mono";
        scoreLabel.innerText = "High-risk signal";

        triggerShockwave(width / 2, height / 2, 'rgba(244, 63, 94,');
        vignette.style.opacity = '1';
        setTimeout(() => { vignette.style.opacity = '0'; }, 1000);

      } else if (isSuspicious) {
        neonContainer.classList.add('is-active');
        card.className = "neon-inner-content rounded-2xl border border-amber-500/30 bg-slate-900/70 backdrop-blur-2xl p-8 md:p-10 relative overflow-hidden transition-all duration-500";
        glow.className = "absolute -right-20 -top-20 w-80 h-80 bg-amber-500/15 rounded-full blur-3xl pointer-events-none";
        iconBox.className = "w-14 h-14 rounded-2xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-500 shadow-[0_0_24px_rgba(245,158,11,0.3)] shrink-0";
        icon.innerText = "report";
        title.className = "text-2xl sm:text-3xl font-bold text-amber-400 tracking-tight mt-0.5";
        title.innerText = "SUSPICIOUS ACTIVITY";
        category.className = "text-xs font-semibold tracking-wider uppercase text-amber-400";
        badge.className = "px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-300 text-[11px] font-medium border border-amber-500/30";
        badge.innerText = "Review Required";
        pSusp.className = "px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-500 text-white shadow-[0_0_12px_rgba(245,158,11,0.45)]";

        scoreCircle.setAttribute('stroke', '#f59e0b');
        scoreVal.className = "text-2xl font-bold text-amber-400 font-mono";
        scoreLabel.innerText = "Moderate Anomaly";

        triggerShockwave(width / 2, height / 2, 'rgba(245, 158, 11,');

      } else if (isUnknown) {
        card.className = "neon-inner-content rounded-2xl border border-slate-500/40 bg-slate-900/70 backdrop-blur-2xl p-8 md:p-10 relative overflow-hidden transition-all duration-500";
        glow.className = "absolute -right-20 -top-20 w-80 h-80 bg-slate-500/10 rounded-full blur-3xl pointer-events-none";
        iconBox.className = "w-14 h-14 rounded-2xl bg-slate-500/10 border border-slate-500/30 flex items-center justify-center text-slate-300 shrink-0";
        icon.innerText = "info";
        title.className = "text-2xl sm:text-3xl font-bold text-slate-200 tracking-tight mt-0.5";
        title.innerText = "REVIEW REQUIRED / UNKNOWN";
        category.className = "text-xs font-semibold tracking-wider uppercase text-slate-300";
        badge.className = "px-2 py-0.5 rounded-full bg-slate-500/20 text-slate-200 text-[11px] font-medium border border-slate-500/30";
        badge.innerText = "Insufficient evidence";
        pSusp.className = "px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-600 text-white";
        scoreCircle.setAttribute('stroke', '#94a3b8');
        scoreVal.className = "text-2xl font-bold text-slate-200 font-mono";
        scoreLabel.innerText = "Unclassified";
      } else {
        card.className = "neon-inner-content rounded-2xl border border-emerald-500/30 bg-slate-900/70 backdrop-blur-2xl p-8 md:p-10 relative overflow-hidden transition-all duration-500";
        glow.className = "absolute -right-20 -top-20 w-80 h-80 bg-emerald-500/15 rounded-full blur-3xl pointer-events-none";
        iconBox.className = "w-14 h-14 rounded-2xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shadow-[0_0_24px_rgba(16,185,129,0.3)] shrink-0";
        icon.innerText = "check_circle";
        title.className = "text-2xl sm:text-3xl font-bold text-emerald-400 tracking-tight mt-0.5";
        title.innerText = "NO CONFIGURED INDICATORS FOUND";
        category.className = "text-xs font-semibold tracking-wider uppercase text-emerald-400";
        badge.className = "px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 text-[11px] font-medium border border-emerald-500/30";
        badge.innerText = "Low-risk media policy";
        pClean.className = "px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500 text-white shadow-[0_0_12px_rgba(16,185,129,0.45)]";

        scoreCircle.setAttribute('stroke', '#10b981');
        scoreVal.className = "text-2xl font-bold text-emerald-400 font-mono";
        scoreLabel.innerText = "Low-risk media policy";

        triggerShockwave(width / 2, height / 2, 'rgba(16, 185, 129,');
      }

      const ai = data.ai_analysis || {};
      const whatEl = document.getElementById('aiSummaryWhat');
      const actionEl = document.getElementById('aiSummaryAction');

      decryptTextAnimation(whatEl, ` ${ai.executive_summary || 'Analysis complete with verified spatial byte mapping.'}`, 750);
      decryptTextAnimation(actionEl, ` ${ai.recommended_action || 'Proceed with standard operational policy.'}`, 900);

      document.getElementById('metricFilename').innerText = data.filename || 'unknown_target';
      document.getElementById('metricMeta').innerText = `${data.detected_format || 'PE'} ${data.extension_spoofed ? '• Format mismatch' : '• Content signature matched'}`;

      const familyName = (data.malware_family && data.malware_family !== 'None (Clean or Out-of-Distribution)')
        ? data.malware_family
        : (data.closest_match_family || 'Standard Clean Baseline');

      document.getElementById('metricType').innerText = isExec ? familyName : (data.verdict || 'Media Signal');
      document.getElementById('metricSubtype').innerText = isExec ? data.threat_vector : `Shannon Entropy: ${data.media_metrics ? data.media_metrics.shannon_entropy : 'N/A'}`;

      const rawConfidence = data.confidence !== null && data.confidence !== undefined ? Number(data.confidence) : null;
      if (rawConfidence === null || !Number.isFinite(rawConfidence)) {
        document.getElementById("metricScoreValue").innerText = "N/A";
        document.getElementById("metricScoreNumber").innerText = "—";
        document.getElementById("metricScoreLabel").innerText = "Heuristic assessment";
        document.getElementById("scoreCircle").setAttribute("stroke-dasharray", "0, 100");
      } else {
        animateRollingScore(Math.round(rawConfidence), isCritical);
        document.getElementById("metricScoreLabel").innerText = "Top-family confidence";
      }

      const parseGradioImage = (imgData) => {
          if (!imgData) return null;
          if (typeof imgData === 'string') {
              return (imgData.startsWith('data:') || imgData.startsWith('http')) ? imgData : `data:image/png;base64,${imgData}`;
          }
          if (imgData.url) return imgData.url;
          return null;
      };
      
      const matrixImg = document.getElementById('matrixImg');
      const heatmapImg = document.getElementById('heatmapImg');
      const finalMatrix = parseGradioImage(data.binary_matrix_base64);
      const finalHeatmap = parseGradioImage(data.gradcam_heatmap_base64);

      if (finalMatrix) {
          matrixImg.src = finalMatrix;
      } else if (uploadedFile && uploadedFile.type && uploadedFile.type.startsWith('image/')) {
          matrixImg.src = URL.createObjectURL(uploadedFile);
      }

      if (finalHeatmap) {
          heatmapImg.src = finalHeatmap;
      } else if (finalMatrix) {
          heatmapImg.src = finalMatrix;
      } else if (uploadedFile && uploadedFile.type && uploadedFile.type.startsWith('image/')) {
          heatmapImg.src = URL.createObjectURL(uploadedFile);
      }

      const detailLabel = document.getElementById('analysisDetailLabel');
      if (!isExec && data.media_metrics) {
        document.getElementById('heatmapCardTitle').innerHTML = '<span class="w-2 h-2 rounded-full bg-sky-400 animate-pulse"></span> Media Forensics & LSB Extraction';
        document.getElementById('matrixStatusLabel').innerHTML = '<span class="material-symbols-outlined text-[16px] text-sky-400">image</span> Raster Pixel Carrier';
        document.getElementById('matrixSublabel').innerText = `Entropy ${data.media_metrics.shannon_entropy}`;
        if (detailLabel) detailLabel.innerText = 'Pixel / LSB inspection';
      } else if (data.document_metrics) {
        const indicators = data.document_metrics.indicators || [];
        const pageEstimate = data.document_metrics.page_count_estimate || 'Unknown';
        document.getElementById('heatmapCardTitle').innerHTML = '<span class="w-2 h-2 rounded-full bg-amber-400"></span> Vector C — PDF Structural Indicators';
        document.getElementById('matrixStatusLabel').innerHTML = '<span class="material-symbols-outlined text-[16px] text-amber-400">picture_as_pdf</span> PDF Object Scan';
        document.getElementById('matrixSublabel').innerText = indicators.length ? indicators.join(', ') : 'No selected indicators';
        document.getElementById('matrixDimensions').innerText = `${pageEstimate} page(s) estimated · static scan`;
        if (detailLabel) detailLabel.innerText = 'Static PDF token inspection';
        const placeholder = (heading, note) => {
          const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="224" height="224"><rect width="224" height="224" fill="#080d1a"/><text x="112" y="104" text-anchor="middle" fill="#fbbf24" font-family="sans-serif" font-size="13">${heading}</text><text x="112" y="128" text-anchor="middle" fill="#94a3b8" font-family="sans-serif" font-size="9">${note}</text></svg>`;
          return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
        };
        matrixImg.src = placeholder('PDF STRUCTURE', 'Static token inspection');
        heatmapImg.src = placeholder('NO GRAD-CAM', 'PDF vector has no CNN heatmap');
        matrixImg.alt = 'PDF structural inspection placeholder';
        heatmapImg.alt = 'Grad-CAM is not generated for PDF documents';
      } else {
        document.getElementById('heatmapCardTitle').innerHTML = '<span class="w-2 h-2 rounded-full bg-rose-500 animate-pulse"></span> Model Attribution — Grad-CAM';
        document.getElementById('matrixStatusLabel').innerHTML = '<span class="material-symbols-outlined text-[16px] text-sky-400">memory</span> Spatial Byte Projection';
        document.getElementById('matrixSublabel').innerText = 'Nataraj Mapping';
        if (detailLabel) detailLabel.innerText = 'Grad-CAM Focus';
      }
    }

    function renderBatchView(data) {
      const items = data.batch_triage_results || [];
      document.getElementById('batchCountBadge').innerText = `${data.total_files_analyzed} Targets Triaged`;

      const tbody = document.getElementById('batchTableBody');
      tbody.innerHTML = items.map(item => {
        if (item.status === 'PROCESSED' || item.status === 'SUCCESS' || !item.error) {
          const v = String(item.verdict || 'UNKNOWN');
          const risk = String(item.risk_level || 'UNKNOWN').toUpperCase();
          const isCrit = risk === 'CRITICAL' || risk === 'HIGH' || v.includes('MALICIOUS');
          const isSusp = risk === 'MEDIUM' || v.includes('SUSPICIOUS');
          const isClean = item.automatic_release_eligible === true &&
            item.triage_status === 'NO_CONFIGURED_INDICATORS' && risk === 'LOW';
          const isUnknown = !isCrit && !isSusp && !isClean;

          let badgeClass = "bg-slate-500/10 text-slate-300 border-slate-500/30";
          if (isCrit) badgeClass = "bg-rose-500/10 text-rose-400 border-rose-500/30 shadow-[0_0_10px_rgba(244,63,94,0.2)]";
          else if (isSusp) badgeClass = "bg-amber-500/10 text-amber-400 border-amber-500/30";
          else if (isClean) badgeClass = "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";

          const spoofBadge = item.extension_spoofed
            ? '<span class="text-rose-400 font-bold">⚠️ YES</span>'
            : '<span class="text-slate-400">NO</span>';

          const detail = item.malware_family || (item.shannon_entropy !== null && item.shannon_entropy !== undefined ? 'Entropy: ' + item.shannon_entropy : (item.threat_vector || 'No classification'));
          const rawConf = item.confidence !== null && item.confidence !== undefined && Number.isFinite(Number(item.confidence)) ? Number(item.confidence).toFixed(1) + '% model confidence' : 'N/A';

          return `
            <tr class="hover:bg-slate-800/40 transition-colors">
              <td class="py-3 px-4 font-semibold text-white">${escapeHTML(item.filename)}</td>
              <td class="py-3 px-4 text-slate-400">${escapeHTML(item.detected_format || 'N/A')}</td>
              <td class="py-3 px-4">${spoofBadge}</td>
              <td class="py-3 px-4">
                <span class="px-2.5 py-1 rounded-lg text-[11px] font-bold border ${badgeClass}">
                  ${escapeHTML(item.verdict)}
                </span>
              </td>
              <td class="py-3 px-4 font-medium text-slate-300">${escapeHTML(detail)}</td>
              <td class="py-3 px-4 font-bold ${isCrit ? 'text-rose-400' : 'text-emerald-400'}">${rawConf}</td>
            </tr>
          `;
        } else {
          return `
            <tr class="bg-rose-950/10 hover:bg-rose-950/20 transition-colors">
              <td class="py-3 px-4 font-semibold text-slate-300">${escapeHTML(item.filename)}</td>
              <td class="py-3 px-4 text-rose-400" colspan="2">${escapeHTML(item.error || 'Failed to process')}</td>
              <td class="py-3 px-4">
                <span class="px-2.5 py-1 rounded-lg text-[11px] font-bold border bg-rose-500/10 text-rose-400 border-rose-500/30">
                  REJECTED
                </span>
              </td>
              <td class="py-3 px-4 text-slate-500">—</td>
              <td class="py-3 px-4 text-slate-500">N/A</td>
            </tr>
          `;
        }
      }).join('');
    }

    const EDGE_STORE_URL = 'https://microsoftedge.microsoft.com/addons/detail/dkkddhfhppmokijklebaipfbpofeidce';

    function openInstallModal(downloadStarted = true) {
      const notice = document.getElementById('downloadStatusNotice');
      if (notice) {
        if (downloadStarted) notice.classList.remove('hidden');
        else notice.classList.add('hidden');
      }
      const modal = document.getElementById('extInstallModal');
      if (modal) modal.classList.remove('hidden');
    }

    function closeInstallModal() {
      const modal = document.getElementById('extInstallModal');
      if (modal) modal.classList.add('hidden');
    }

    function triggerExtensionInstall() {
      if (EDGE_STORE_URL && EDGE_STORE_URL.startsWith('https://')) {
        window.open(EDGE_STORE_URL, '_blank', 'noopener,noreferrer');
        return;
      }
      alert('The Microsoft Edge Add-ons listing is not available. Contact the project maintainer for the reviewed candidate package.');
      openInstallModal(false);
    }

    function copyExtUrl(urlText, btnEl) {
      navigator.clipboard.writeText(urlText).then(() => {
        const span = btnEl.querySelector('span:last-child');
        const original = span.innerText;
        span.innerText = 'Copied! Paste in address bar';
        setTimeout(() => { span.innerText = original; }, 2200);
      });
    }

    function markExtensionInstalled(version = 'unknown') {
      const headerBtn = document.getElementById('installExtBtn');
      const headerIcon = document.getElementById('installExtIcon');
      const headerLabel = document.getElementById('installExtLabel');
      if (headerBtn) {
        headerBtn.className = "px-3.5 py-2 rounded-xl bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-xs font-semibold tracking-wide flex items-center gap-2 cursor-pointer";
        headerIcon.innerText = "verified";
        headerLabel.innerText = `Inspection Ready (v${version})`;
      }

      const bannerBadge = document.getElementById('bannerShieldBadge');
      const bannerTitle = document.getElementById('bannerShieldTitle');
      const bannerDesc = document.getElementById('bannerShieldDesc');
      const bannerBtn = document.getElementById('bannerInstallBtn');
      if (bannerBadge) {
        bannerBadge.className = "px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30";
        bannerBadge.innerText = `CONNECTED • v${version}`;
        bannerTitle.innerText = "Threat Lens Browser Inspection Extension is Active";
        bannerDesc.innerText = "Attachment inspection is available on supported Gmail and WhatsApp Web flows. Coverage depends on site behavior, file size and supported formats.";
        bannerBtn.innerHTML = '<span class="material-symbols-outlined text-[17px]">check_circle</span><span>Installed</span>';
        bannerBtn.className = "px-4 py-2 rounded-xl bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 text-xs font-semibold flex items-center gap-1.5 cursor-pointer";
      }
    }

    window.addEventListener('THREATLENS_EXTENSION_READY', (e) => {
      const ver = (e.detail && e.detail.version) || 'unknown';
      markExtensionInstalled(ver);
    });

    if (document.documentElement.dataset.threatlensInstalled) {
      markExtensionInstalled(document.documentElement.dataset.threatlensInstalled);
    }

    document.getElementById('installExtBtn')?.addEventListener('click', triggerExtensionInstall);
    document.getElementById('bannerInstallBtn')?.addEventListener('click', triggerExtensionInstall);
    document.getElementById('setupGuideBtn')?.addEventListener('click', () => openInstallModal(false));
    document.getElementById('fileInput')?.addEventListener('change', handleFileSelect);
    document.getElementById('scanBtn')?.addEventListener('click', runTriage);
    document.getElementById('dropZone')?.addEventListener('click', () => document.getElementById('fileInput')?.click());
    document.getElementById('dropZone')?.addEventListener('dragover', handleDragOver);
    document.getElementById('dropZone')?.addEventListener('dragleave', handleDragLeave);
    document.getElementById('dropZone')?.addEventListener('drop', handleDrop);
    document.getElementById('exportReportBtn')?.addEventListener('click', exportIncidentReport);
    document.getElementById('printReportBtn')?.addEventListener('click', () => window.print());
    document.querySelectorAll('[data-copy-url]').forEach((btn) => {
      btn.addEventListener('click', () => copyExtUrl(btn.dataset.copyUrl, btn));
    });
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', closeInstallModal);
    });
