const passwordInput = document.getElementById("password-input");
const toggleBtn = document.getElementById("toggle-btn");
const copyBtn = document.getElementById("copy-btn");
const generateBtn = document.getElementById("generate-btn");
const meterBar = document.getElementById("meter-bar");
const strengthLabel = document.getElementById("strength-label");
const entropyLabel = document.getElementById("entropy-label");
const crackTimeLabel = document.getElementById("crack-time-label");
const breachBtn = document.getElementById("breach-btn");
const breachResult = document.getElementById("breach-result");
const hashPrefix = document.getElementById("hash-prefix");
const hashSuffix = document.getElementById("hash-suffix");
const hashStatus = document.getElementById("hash-status");
const patternWarnings = document.getElementById("pattern-warnings");

const checks = {
  length: document.getElementById("chk-length"),
  upper: document.getElementById("chk-upper"),
  lower: document.getElementById("chk-lower"),
  number: document.getElementById("chk-number"),
  symbol: document.getElementById("chk-symbol"),
};

// Toggle password visibility
toggleBtn.addEventListener("click", () => {
  const isPassword = passwordInput.type === "password";
  passwordInput.type = isPassword ? "text" : "password";
  toggleBtn.querySelector("span").textContent = isPassword ? "Hide" : "Show";
});

// Copy password to clipboard
copyBtn.addEventListener("click", async () => {
  if (!passwordInput.value) return;
  try {
    await navigator.clipboard.writeText(passwordInput.value);
    const span = copyBtn.querySelector("span");
    span.textContent = "Copied!";
    setTimeout(() => (span.textContent = "Copy"), 1500);
  } catch {
    const span = copyBtn.querySelector("span");
    span.textContent = "Failed";
    setTimeout(() => (span.textContent = "Copy"), 1500);
  }
});

// Generate a cryptographically secure 18-character password
generateBtn.addEventListener("click", () => {
  const chars =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}?";
  const length = 18;
  const randomValues = new Uint32Array(length);
  crypto.getRandomValues(randomValues);

  let generated = "";
  for (let i = 0; i < length; i++) {
    generated += chars[randomValues[i] % chars.length];
  }

  passwordInput.value = generated;
  passwordInput.type = "text";
  toggleBtn.querySelector("span").textContent = "Hide";
  passwordInput.dispatchEvent(new Event("input"));
});

// Calculate approximate password entropy (in bits)
function calculateEntropy(password) {
  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

  if (poolSize === 0 || password.length === 0) return 0;
  return Math.round(password.length * Math.log2(poolSize));
}

// Estimate brute-force crack time assuming 10 billion guesses/sec
function estimateCrackTime(entropy) {
  if (entropy === 0) return "—";
  const guessesPerSecond = 1e10;
  const seconds = Math.pow(2, entropy) / guessesPerSecond;

  if (seconds < 0.001) return "Instant (< 1 ms)";
  if (seconds < 1) return `~${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `~${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `~${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `~${Math.round(seconds / 3600)} hours`;
  if (seconds < 31536000) return `~${Math.round(seconds / 86400)} days`;
  const years = seconds / 31536000;
  if (years < 1000) return `~${Math.round(years)} years`;
  if (years < 1e6) return `~${Math.round(years / 1000)} thousand years`;
  if (years < 1e9) return `~${Math.round(years / 1e6)} million years`;
  return "Billions of years+";
}

// Detect weak patterns that bypass basic entropy checks
function detectPatterns(password) {
  const warnings = [];
  const lower = password.toLowerCase();

  // 1. Repeated characters
  if (/(.)\1{2,}/.test(password)) {
    warnings.push("Repeated characters detected (e.g., 'aaa' or '111').");
  }

  // 2. Common keyboard walks
  const keyboardRows = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
  ];
  const reversed = lower.split("").reverse().join("");
  const hasWalk = keyboardRows.some((row) => {
    for (let i = 0; i <= row.length - 4; i++) {
      const seq = row.slice(i, i + 4);
      if (lower.includes(seq) || reversed.includes(seq)) {
        return true;
      }
    }
    return false;
  });
  if (hasWalk) {
    warnings.push("Keyboard walk or sequential run found (e.g., 'qwer', '1234').");
  }

  // 3. Alphabetical runs
  const alpha = "abcdefghijklmnopqrstuvwxyz";
  const hasAlphaRun = (() => {
    for (let i = 0; i <= alpha.length - 4; i++) {
      const seq = alpha.slice(i, i + 4);
      if (lower.includes(seq) || reversed.includes(seq)) {
        return true;
      }
    }
    return false;
  })();
  if (hasAlphaRun) {
    warnings.push("Alphabetical sequence detected (e.g., 'abcd').");
  }

  // 4. Common weak words
  const normalized = lower
    .replace(/@/g, "a")
    .replace(/0/g, "o")
    .replace(/1/g, "i")
    .replace(/3/g, "e")
    .replace(/\$/g, "s");
  const commonWords = [
    "password", "admin", "welcome", "login", "letmein",
    "dragon", "monkey", "master", "iloveyou", "sunshine"
  ];
  if (commonWords.some((word) => normalized.includes(word))) {
    warnings.push("Contains a commonly targeted dictionary word.");
  }

  // 5. Year pattern
  if (/(19\d{2}|20\d{2})/.test(password)) {
    warnings.push("Contains a year pattern—attackers test dates early.");
  }

  return warnings;
}

// Generate uppercase SHA-1 hex hash locally using Web Crypto API
async function sha1Hash(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await crypto.subtle.digest("SHA-1", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

// Update UI on every keystroke
passwordInput.addEventListener("input", async () => {
  const pwd = passwordInput.value;
  breachResult.className = "breach-result hidden";
  breachBtn.disabled = pwd.length === 0;

  const rules = {
    length: pwd.length >= 12,
    upper: /[A-Z]/.test(pwd),
    lower: /[a-z]/.test(pwd),
    number: /[0-9]/.test(pwd),
    symbol: /[^a-zA-Z0-9]/.test(pwd),
  };

  Object.keys(rules).forEach((key) => {
    checks[key].classList.toggle("valid", rules[key]);
  });

  const entropy = calculateEntropy(pwd);
  entropyLabel.textContent = `${entropy} bits entropy`;
  crackTimeLabel.textContent = estimateCrackTime(entropy);

  if (pwd.length === 0) {
    meterBar.style.width = "0%";
    strengthLabel.textContent = "Enter a password";
    if (hashPrefix) hashPrefix.textContent = "-----";
    if (hashSuffix) hashSuffix.textContent = "-----------------------------------";
    if (hashStatus) hashStatus.textContent = "[IDLE]";
    if (patternWarnings) {
      patternWarnings.className = "pattern-warnings hidden";
      patternWarnings.innerHTML = "";
    }
    return;
  } else if (entropy < 40) {
    meterBar.style.width = "25%";
    meterBar.style.backgroundColor = "var(--accent-red)";
    strengthLabel.textContent = "Weak";
    strengthLabel.style.color = "var(--accent-red)";
  } else if (entropy < 60) {
    meterBar.style.width = "50%";
    meterBar.style.backgroundColor = "var(--accent-amber)";
    strengthLabel.textContent = "Moderate";
    strengthLabel.style.color = "var(--accent-amber)";
  } else if (entropy < 80) {
    meterBar.style.width = "75%";
    meterBar.style.backgroundColor = "var(--accent-blue)";
    strengthLabel.textContent = "Strong";
    strengthLabel.style.color = "var(--accent-blue)";
  } else {
    meterBar.style.width = "100%";
    meterBar.style.backgroundColor = "var(--accent-green)";
    strengthLabel.textContent = "Very Strong";
    strengthLabel.style.color = "var(--accent-green)";
  }

  // Run pattern detection
  if (patternWarnings) {
    const warnings = detectPatterns(pwd);
    if (warnings.length > 0) {
      patternWarnings.className = "pattern-warnings";
      patternWarnings.innerHTML = warnings
        .map((msg) => `<div>${msg}</div>`)
        .join("");

      const adjustedEntropy = Math.max(5, entropy - warnings.length * 15);
      entropyLabel.textContent = `${adjustedEntropy} bits eff. (${entropy} raw)`;
      crackTimeLabel.textContent = estimateCrackTime(adjustedEntropy);

      if (adjustedEntropy < 40) {
        meterBar.style.width = "25%";
        meterBar.style.backgroundColor = "var(--accent-red)";
        strengthLabel.textContent = "Weak (Pattern Detected)";
        strengthLabel.style.color = "var(--accent-red)";
      } else if (adjustedEntropy < 60) {
        meterBar.style.width = "50%";
        meterBar.style.backgroundColor = "var(--accent-amber)";
        strengthLabel.textContent = "Moderate (Pattern Penalty)";
        strengthLabel.style.color = "var(--accent-amber)";
      }
    } else {
      patternWarnings.className = "pattern-warnings hidden";
      patternWarnings.innerHTML = "";
    }
  }

  // Live SHA-1 preview
  if (hashPrefix && hashSuffix && hashStatus) {
    const fullHash = await sha1Hash(pwd);
    hashPrefix.textContent = fullHash.slice(0, 5);
    hashSuffix.textContent = fullHash.slice(5);
    hashStatus.textContent = "[HASHED LOCALLY]";
  }
});

// Check password against HIBP Pwned Passwords API using k-anonymity
breachBtn.addEventListener("click", async () => {
  const pwd = passwordInput.value;
  if (!pwd) return;

  breachBtn.disabled = true;
  breachBtn.textContent = "Checking breach registry...";
  breachResult.className = "breach-result hidden";

  try {
    const fullHash = await sha1Hash(pwd);
    const prefix = fullHash.slice(0, 5);
    const suffix = fullHash.slice(5);

    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
    if (!response.ok) {
      throw new Error(`API returned status ${response.status}`);
    }

    const bodyText = await response.text();
    const lines = bodyText.split("\n");

    let breachCount = 0;
    for (const line of lines) {
      const [returnedSuffix, count] = line.trim().split(":");
      if (returnedSuffix === suffix) {
        breachCount = parseInt(count, 10);
        break;
      }
    }

    if (breachCount > 0) {
      breachResult.className = "breach-result pwned";
      breachResult.textContent = `⚠ Compromised! This password was exposed ${breachCount.toLocaleString()} times in known data breaches. Do not use it.`;
    } else {
      breachResult.className = "breach-result safe";
      breachResult.textContent = "✓ No matches found in known HIBP data breaches.";
    }
  } catch (err) {
    breachResult.className = "breach-result error";
    breachResult.textContent = `Could not reach breach API: ${err.message}`;
  } finally {
    breachBtn.disabled = false;
    breachBtn.textContent = "Check Data Breaches (HIBP)";
  }
});

// --- Animated Cybersecurity Ambient Particle Grid ---
const canvas = document.getElementById("matrix-bg");
if (canvas) {
  const ctx = canvas.getContext("2d");
  let particles = [];

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    initParticles();
    const count = Math.min(85, Math.floor((canvas.width * canvas.height) / 14000));
  }

  class Particle {
    constructor() {
      this.x = Math.random() * canvas.width;
      this.y = Math.random() * canvas.height;
      this.vx = (Math.random() - 0.5) * 0.4;
      this.vy = (Math.random() - 0.5) * 0.4;
      this.radius = Math.random() * 1.5 + 0.5;
    }
    update() {
      this.x += this.vx;
      this.y += this.vy;
      if (this.x < 0 || this.x > canvas.width) this.vx *= -1;
      if (this.y < 0 || this.y > canvas.height) this.vy *= -1;
    }
    draw() {
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(56, 189, 248, 0.3)";
      ctx.fill();
    }
  }

  function initParticles() {
    particles = [];
    const count = Math.min(60, Math.floor((canvas.width * canvas.height) / 25000));
    for (let i = 0; i < count; i++) {
      particles.push(new Particle());
    }
  }

  window.addEventListener("resize", resize);
  resize();

 function animate() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    for (let i = 0; i < particles.length; i++) {
      particles[i].update();
      particles[i].draw();

      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 155) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(56, 189, 248, ${0.38 * (1 - dist / 155)})`;
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      }
    }
    requestAnimationFrame(animate);
  }
  animate();

    // Draw network connections
    for (let i = 0; i < particles.length; i++) {
      particles[i].update();
      particles[i].draw();

      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 120) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(56, 189, 248, ${0.12 * (1 - dist / 120)})`;
          ctx.lineWidth = 0.8;
          ctx.stroke();
        }
      }
    }
    requestAnimationFrame(animate);
  }
  animate();
// --- Local User Login & Generated Password Vault ---
const authLoggedOut = document.getElementById("auth-logged-out");
const authLoggedIn = document.getElementById("auth-logged-in");
const authUserInput = document.getElementById("auth-user");
const authPassInput = document.getElementById("auth-pass");
const loginBtn = document.getElementById("login-btn");
const logoutBtn = document.getElementById("logout-btn");
const activeUserLabel = document.getElementById("active-user-label");
const vaultSection = document.getElementById("vault-section");
const vaultCount = document.getElementById("vault-count");
const pwdLabelInput = document.getElementById("pwd-label");
const savePwdBtn = document.getElementById("save-pwd-btn");
const savedList = document.getElementById("saved-list");

const USERS_KEY = "pa_users_v1";
const SESSION_KEY = "pa_active_user";

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const buf = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function getUsers() {
  return JSON.parse(localStorage.getItem(USERS_KEY) || "{}");
}

function saveUsers(users) {
  localStorage.setItem(USERS_KEY, JSON.stringify(users));
}

function renderVault(username) {
  const users = getUsers();
  const items = users[username]?.passwords || [];
  vaultCount.textContent = `${items.length} saved`;
  savedList.innerHTML = "";

  if (items.length === 0) {
    savedList.innerHTML = `<li style="color:#64748b;font-size:0.75rem;text-align:center;padding:8px;">No passwords saved yet. Generate or enter one above.</li>`;
    return;
  }

  items.forEach((item, idx) => {
    const li = document.createElement("li");
    li.className = "saved-item";
    li.innerHTML = `
      <div class="saved-info">
        <span class="saved-label">${item.label}</span>
        <span class="saved-pass">${item.value}</span>
      </div>
      <div class="saved-actions">
        <button class="mini-btn" type="button" data-copy="${idx}">Copy</button>
        <button class="mini-btn danger" type="button" data-del="${idx}">Del</button>
      </div>
    `;
    savedList.appendChild(li);
  });

  savedList.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const i = btn.getAttribute("data-copy");
      await navigator.clipboard.writeText(items[i].value);
      btn.textContent = "Copied!";
      setTimeout(() => (btn.textContent = "Copy"), 1200);
    });
  });

  savedList.querySelectorAll("[data-del]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const i = Number(btn.getAttribute("data-del"));
      const u = getUsers();
      u[username].passwords.splice(i, 1);
      saveUsers(u);
      renderVault(username);
    });
  });
}

function setLoggedInUI(username) {
  if (username) {
    authLoggedOut.classList.add("hidden");
    authLoggedIn.classList.remove("hidden");
    vaultSection.classList.remove("hidden");
    activeUserLabel.textContent = username;
    renderVault(username);
  } else {
    authLoggedOut.classList.remove("hidden");
    authLoggedIn.classList.add("hidden");
    vaultSection.classList.add("hidden");
  }
}

function savePasswordForUser(username, label, value) {
  if (!username || !value) return;
  const users = getUsers();
  if (!users[username]) return;
  users[username].passwords.unshift({
    label: label || `Generated ${new Date().toLocaleTimeString()}`,
    value,
  });
  saveUsers(users);
  renderVault(username);
}

// Login or auto-register
loginBtn.addEventListener("click", async () => {
  const username = authUserInput.value.trim().toLowerCase();
  const master = authPassInput.value;
  if (!username || !master) return alert("Enter both username and master password.");

  const users = getUsers();
  const masterHash = await sha256Hex(master);

  if (!users[username]) {
    users[username] = { masterHash, passwords: [] };
    saveUsers(users);
  } else if (users[username].masterHash !== masterHash) {
    return alert("Incorrect master password for this username.");
  }

  localStorage.setItem(SESSION_KEY, username);
  authPassInput.value = "";
  setLoggedInUI(username);
});

logoutBtn.addEventListener("click", () => {
  localStorage.removeItem(SESSION_KEY);
  setLoggedInUI(null);
});

savePwdBtn.addEventListener("click", () => {
  const user = localStorage.getItem(SESSION_KEY);
  if (!user || !passwordInput.value) return;
  savePasswordForUser(user, pwdLabelInput.value.trim(), passwordInput.value);
  pwdLabelInput.value = "";
});

// Auto-save whenever the user generates a password while logged in
generateBtn.addEventListener("click", () => {
  const user = localStorage.getItem(SESSION_KEY);
  if (user && passwordInput.value) {
    savePasswordForUser(user, pwdLabelInput.value.trim(), passwordInput.value);
  }
});

// Restore session on reload
const existingSession = localStorage.getItem(SESSION_KEY);
if (existingSession && getUsers()[existingSession]) {
  setLoggedInUI(existingSession);
}