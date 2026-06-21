// PassForge - script.js
// Author: Shoaib
// Password generator with entropy meter, history, and stats
// Uses crypto.getRandomValues() instead of Math.random() for better security

// character sets
const CHARS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  numbers: "0123456789",
  special: "!@#$%^&*()-_=+[]{}|;:,.<>?/",
};

// characters that look similar and cause confusion
const AMBIGUOUS_CHARS = new Set(["0", "O", "1", "I", "l"]);

// app state - keeps track of everything
let appState = {
  history: [],
  totalGenerated: 0,
  totalCopied: 0,
  lengthSum: 0,
  bitsSum: 0,
};

// -----------------------------------------------
// utility functions
// -----------------------------------------------

// pick a random character using crypto API (more secure than Math.random)
function randomChar(str) {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return str[arr[0] % str.length];
}

// shuffle array in place (Fisher-Yates algorithm)
function shuffleArray(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    const j = buf[0] % (i + 1);
    // swap
    let temp = arr[i];
    arr[i] = arr[j];
    arr[j] = temp;
  }
}

// escape HTML to prevent XSS when inserting passwords into DOM
function escapeHTML(str) {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// get current time as HH:MM string
function getTime() {
  return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

// -----------------------------------------------
// password generation
// -----------------------------------------------

// build the character pool based on what the user selected
function buildCharPool(selectedTypes, excludeAmbiguous) {
  let pool = "";

  for (const [type, isSelected] of Object.entries(selectedTypes)) {
    if (isSelected) {
      pool += CHARS[type];
    }
  }

  // remove ambiguous chars if toggle is on
  if (excludeAmbiguous) {
    pool = pool.split("").filter(c => !AMBIGUOUS_CHARS.has(c)).join("");
  }

  return pool;
}

// generate a single password
function generateOne(length, selectedTypes, excludeAmbiguous) {
  const pool = buildCharPool(selectedTypes, excludeAmbiguous);

  if (!pool) return null;

  // make sure we include at least one char from each selected type
  const guaranteed = [];
  for (const [type, isSelected] of Object.entries(selectedTypes)) {
    if (!isSelected) continue;

    let typeChars = CHARS[type];
    if (excludeAmbiguous) {
      typeChars = typeChars.split("").filter(c => !AMBIGUOUS_CHARS.has(c)).join("");
    }

    if (typeChars.length > 0) {
      guaranteed.push(randomChar(typeChars));
    }
  }

  // fill the rest of the password with random chars from the full pool
  const remaining = length - guaranteed.length;
  const extra = [];
  for (let i = 0; i < remaining; i++) {
    extra.push(randomChar(pool));
  }

  // combine and shuffle so guaranteed chars aren't always at the start
  const all = [...guaranteed, ...extra];
  shuffleArray(all);

  return all.join("").slice(0, length);
}

// calculate entropy in bits: length * log2(poolSize)
function calcEntropy(length, selectedTypes, excludeAmbiguous) {
  const pool = buildCharPool(selectedTypes, excludeAmbiguous);
  if (!pool) return 0;
  return Math.round(length * Math.log2(pool.length));
}

// -----------------------------------------------
// reading UI inputs
// -----------------------------------------------

function getSelectedTypes() {
  const types = {};
  document.querySelectorAll(".chip").forEach(chip => {
    types[chip.dataset.type] = chip.classList.contains("on");
  });
  return types;
}

function getLength() {
  return parseInt(document.getElementById("lenSlider").value);
}

function getQuantity() {
  const val = parseInt(document.getElementById("qtyIn").value);
  return Math.max(1, Math.min(10, val));
}

function getExcludeAmbiguous() {
  return document.getElementById("exAmb").checked;
}

// -----------------------------------------------
// UI update functions
// -----------------------------------------------

// update the strength bar and label
function updateStrengthBar(bits) {
  const fill = document.getElementById("strFill");
  const label = document.getElementById("strLabel");

  let percentage, color, text;

  if (bits === 0) {
    percentage = 0;
    color = "transparent";
    text = "-";
  } else if (bits < 40) {
    percentage = 15;
    color = "#DC2626";
    text = "Very Weak";
  } else if (bits < 60) {
    percentage = 35;
    color = "#D97706";
    text = "Weak";
  } else if (bits < 80) {
    percentage = 55;
    color = "#CA8A04";
    text = "Moderate";
  } else if (bits < 100) {
    percentage = 75;
    color = "#16A34A";
    text = "Strong";
  } else {
    percentage = 100;
    color = "#F97316";
    text = "Very Strong";
  }

  fill.style.width = percentage + "%";
  fill.style.background = color;
  label.textContent = text;
  label.style.color = color;
}

// update the 20-segment entropy visualizer
function updateEntropyMeter(bits) {
  const container = document.getElementById("entSegs");
  const bitsLabel = document.getElementById("entBits");

  const totalSegments = 20;
  const filledCount = Math.min(Math.round(bits / 10), totalSegments);

  container.innerHTML = "";

  for (let i = 0; i < totalSegments; i++) {
    const seg = document.createElement("div");
    seg.className = "ent-seg";

    if (i < filledCount) {
      seg.classList.add("on");

      // color transitions: red -> yellow -> green -> orange
      const ratio = i / (totalSegments - 1);
      let hue;
      if (ratio < 0.33) {
        hue = Math.round(ratio * 3 * 30);
      } else if (ratio < 0.66) {
        hue = Math.round(30 + (ratio - 0.33) * 3 * 90);
      } else {
        hue = Math.round(120 + (ratio - 0.66) * 3 * 60);
      }
      seg.style.background = `hsl(${hue}, 85%, 48%)`;
    }

    container.appendChild(seg);
  }

  bitsLabel.textContent = bits + " bits";
}

// sync the slider's orange fill to match current value
function syncSlider() {
  const slider = document.getElementById("lenSlider");
  const min = parseInt(slider.min);
  const max = parseInt(slider.max);
  const val = parseInt(slider.value);
  const percent = ((val - min) / (max - min) * 100).toFixed(1) + "%";
  slider.style.setProperty("--fill", percent);
  document.getElementById("lenVal").textContent = val;
}

// show password in the output box
function displayPassword(password) {
  const el = document.getElementById("pwText");
  el.textContent = password;
  el.classList.remove("pw-placeholder");
}

// reset output box to placeholder
function clearOutput() {
  const el = document.getElementById("pwText");
  el.textContent = 'Click "Generate" to create a password';
  el.classList.add("pw-placeholder");
  document.getElementById("multiList").innerHTML = "";
  updateStrengthBar(0);
  updateEntropyMeter(0);
}

// render batch results (when qty > 1)
function renderBatchResults(passwords) {
  const container = document.getElementById("multiList");
  container.innerHTML = "";

  // only show list if more than 1 password
  if (passwords.length <= 1) return;

  passwords.forEach((pw, index) => {
    const row = document.createElement("div");
    row.className = "res-row";
    row.innerHTML = `
      <span class="res-idx">${String(index + 1).padStart(2, "0")}</span>
      <span class="res-pw">${escapeHTML(pw)}</span>
      <button class="res-copy" data-pw="${escapeHTML(pw)}">Copy</button>
    `;
    container.appendChild(row);
  });

  // attach copy events to each row
  container.querySelectorAll(".res-copy").forEach(btn => {
    btn.addEventListener("click", () => {
      copyText(btn.dataset.pw, btn);
    });
  });
}

// -----------------------------------------------
// history
// -----------------------------------------------

function addToHistory(entries) {
  // add new entries at the top
  appState.history = [...entries, ...appState.history].slice(0, 20);

  // save to localStorage so it persists after page refresh
  try {
    localStorage.setItem("passforge_history", JSON.stringify(appState.history));
  } catch (e) {
    // localStorage might be blocked in some browsers
  }

  renderHistory();
}

function renderHistory() {
  const container = document.getElementById("histList");

  if (appState.history.length === 0) {
    container.innerHTML = '<div class="empty">No passwords yet. Generate one above!</div>';
    return;
  }

  container.innerHTML = "";

  appState.history.forEach(item => {
    const row = document.createElement("div");
    row.className = "hist-row";
    row.innerHTML = `
      <span class="hist-pw">${escapeHTML(item.pw)}</span>
      <div class="hist-meta">
        ${item.len} chars<br/>
        ${item.bits} bits<br/>
        ${item.time}
      </div>
      <button class="hist-copy" data-pw="${escapeHTML(item.pw)}">Copy</button>
    `;
    container.appendChild(row);
  });

  container.querySelectorAll(".hist-copy").forEach(btn => {
    btn.addEventListener("click", () => copyText(btn.dataset.pw, btn));
  });
}

// -----------------------------------------------
// stats
// -----------------------------------------------

function updateStats() {
  document.getElementById("sTotal").textContent = appState.totalGenerated;
  document.getElementById("sCopied").textContent = appState.totalCopied;

  if (appState.totalGenerated > 0) {
    const avgLen = Math.round(appState.lengthSum / appState.totalGenerated);
    const avgBits = Math.round(appState.bitsSum / appState.totalGenerated);
    document.getElementById("sAvgLen").textContent = avgLen;
    document.getElementById("sAvgBits").textContent = avgBits;
  }

  // save stats too
  try {
    localStorage.setItem("passforge_stats", JSON.stringify({
      totalGenerated: appState.totalGenerated,
      totalCopied: appState.totalCopied,
      lengthSum: appState.lengthSum,
      bitsSum: appState.bitsSum,
    }));
  } catch (e) {}
}

// -----------------------------------------------
// clipboard
// -----------------------------------------------

async function copyText(text, buttonEl) {
  try {
    await navigator.clipboard.writeText(text);

    // show green checkmark on button temporarily
    if (buttonEl) {
      const original = buttonEl.innerHTML;
      buttonEl.innerHTML = "✓";
      buttonEl.classList.add("ok");
      setTimeout(() => {
        buttonEl.innerHTML = original;
        buttonEl.classList.remove("ok");
      }, 1400);
    }

    appState.totalCopied++;
    updateStats();
    showToast("Copied to clipboard!");

  } catch (err) {
    showToast("Copy failed - please select manually.");
  }
}

// -----------------------------------------------
// toast
// -----------------------------------------------

let toastTimeout;

function showToast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.add("show");

  clearTimeout(toastTimeout);
  toastTimeout = setTimeout(() => {
    el.classList.remove("show");
  }, 2000);
}

// -----------------------------------------------
// main generate action
// -----------------------------------------------

function handleGenerate() {
  const length = getLength();
  const selectedTypes = getSelectedTypes();
  const excludeAmbiguous = getExcludeAmbiguous();
  const quantity = getQuantity();

  // validate - at least one type must be selected
  const anySelected = Object.values(selectedTypes).some(v => v === true);
  if (!anySelected) {
    showToast("Please select at least one character type!");
    return;
  }

  // generate all passwords
  const passwords = [];
  for (let i = 0; i < quantity; i++) {
    const pw = generateOne(length, selectedTypes, excludeAmbiguous);
    if (pw) passwords.push(pw);
  }

  if (passwords.length === 0) {
    showToast("Could not generate - check your settings.");
    return;
  }

  // calculate entropy for display
  const bits = calcEntropy(length, selectedTypes, excludeAmbiguous);

  // show first password in main box
  displayPassword(passwords[0]);
  updateStrengthBar(bits);
  updateEntropyMeter(bits);

  // show all passwords if batch
  renderBatchResults(passwords);

  // add to history
  const currentTime = getTime();
  const historyEntries = passwords.map(pw => ({
    pw: pw,
    len: length,
    bits: bits,
    time: currentTime,
  }));
  addToHistory(historyEntries);

  // update stats
  appState.totalGenerated += passwords.length;
  appState.lengthSum += length * passwords.length;
  appState.bitsSum += bits * passwords.length;
  updateStats();
}

// update entropy preview when settings change (without generating)
function updateLivePreview() {
  const bits = calcEntropy(getLength(), getSelectedTypes(), getExcludeAmbiguous());
  updateEntropyMeter(bits);
  updateStrengthBar(bits);
}

// -----------------------------------------------
// event listeners
// -----------------------------------------------

document.getElementById("genBtn").addEventListener("click", handleGenerate);

document.getElementById("clrBtn").addEventListener("click", clearOutput);

document.getElementById("copyBtn").addEventListener("click", () => {
  const el = document.getElementById("pwText");
  if (!el.classList.contains("pw-placeholder") && el.textContent) {
    copyText(el.textContent, document.getElementById("copyBtn"));
  }
});

document.getElementById("lenSlider").addEventListener("input", () => {
  syncSlider();
  updateLivePreview();
});

document.querySelectorAll(".chip").forEach(chip => {
  chip.addEventListener("click", () => {
    chip.classList.toggle("on");
    updateLivePreview();
  });
});

document.getElementById("exAmb").addEventListener("change", updateLivePreview);

document.getElementById("qMinus").addEventListener("click", () => {
  const input = document.getElementById("qtyIn");
  input.value = Math.max(1, parseInt(input.value) - 1);
});

document.getElementById("qPlus").addEventListener("click", () => {
  const input = document.getElementById("qtyIn");
  input.value = Math.min(10, parseInt(input.value) + 1);
});

document.getElementById("clrHist").addEventListener("click", () => {
  appState.history = [];
  try { localStorage.removeItem("passforge_history"); } catch (e) {}
  renderHistory();
  showToast("History cleared.");
});

// press Enter to generate
document.addEventListener("keydown", function(e) {
  if (e.key === "Enter" && document.activeElement.tagName !== "BUTTON") {
    handleGenerate();
  }
});

// -----------------------------------------------
// init - runs when page loads
// -----------------------------------------------

function init() {
  // load saved history from localStorage
  try {
    const savedHistory = localStorage.getItem("passforge_history");
    if (savedHistory) {
      appState.history = JSON.parse(savedHistory);
    }
  } catch (e) {}

  // load saved stats
  try {
    const savedStats = localStorage.getItem("passforge_stats");
    if (savedStats) {
      const s = JSON.parse(savedStats);
      appState.totalGenerated = s.totalGenerated || 0;
      appState.totalCopied = s.totalCopied || 0;
      appState.lengthSum = s.lengthSum || 0;
      appState.bitsSum = s.bitsSum || 0;
    }
  } catch (e) {}

  syncSlider();
  updateEntropyMeter(0);
  updateStrengthBar(0);
  renderHistory();
  updateStats();

  // auto-generate on load so the page isn't empty
  handleGenerate();
}

init();
