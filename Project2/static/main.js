// Small helper JS for the AES visualizer UI
function randHexBytes(n) {
  const arr = new Uint8Array(n);
  window.crypto.getRandomValues(arr);
  return Array.from(arr).map(b => b.toString(16).padStart(2,'0')).join('');
}

function setHandlers() {
  const genKey = document.getElementById('genKey');
  const genIV = document.getElementById('genIV');
  const genCtr = document.getElementById('genCtr');
  const clearForm = document.getElementById('clearForm');

  genKey && genKey.addEventListener('click', () => {
    // determine selected key_size from radio seg
    const sel = document.querySelector('input[name="key_size"]:checked');
    const sz = sel ? parseInt(sel.value, 10) : 128;
    const bytes = Math.max(1, sz/8);
    document.getElementById('key_hex').value = randHexBytes(bytes);
  });

  genIV && genIV.addEventListener('click', () => {
    document.getElementById('iv_hex').value = randHexBytes(16);
  });

  genCtr && genCtr.addEventListener('click', () => {
    document.getElementById('counter_hex').value = randHexBytes(16);
  });

  clearForm && clearForm.addEventListener('click', () => {
    document.getElementById('key_hex').value = '';
    document.getElementById('iv_hex').value = '00000000000000000000000000000000';
    document.getElementById('counter_hex').value = '00000000000000000000000000000000';
    document.getElementById('plaintext').value = '';
  });

  // Mode tab handling
  const modeTabs = document.querySelectorAll('.mode-tab');
  const modeInput = document.getElementById('modeInput') || document.querySelector('select[name="mode"]');
  const modeNameSpan = document.getElementById('modeNameSpan');
  modeTabs.forEach(t => t.addEventListener('click', (e) => {
    modeTabs.forEach(x => x.classList.remove('active'));
    e.currentTarget.classList.add('active');
    const mode = e.currentTarget.dataset.mode;
    // also update hidden select if present
    if (modeInput) modeInput.value = mode;
    // update mode name in learn button
    if (modeNameSpan) modeNameSpan.textContent = mode;
    // show/hide IV and counter controls depending on mode
    const ivGroup = document.getElementById('ivGroup');
    const counterGroup = document.getElementById('counterGroup');
    if (ivGroup && counterGroup) {
      if (mode === 'ECB') {
        ivGroup.style.display = 'none';
        counterGroup.style.display = 'none';
      } else if (mode === 'CBC' || mode === 'CFB' || mode === 'OFB') {
        ivGroup.style.display = '';
        counterGroup.style.display = 'none';
      } else if (mode === 'CTR') {
        ivGroup.style.display = 'none';
        counterGroup.style.display = '';
      }
    }
  }));

  // Learn mode button
  const modeInfoBtn = document.getElementById('modeInfoBtn');
  if (modeInfoBtn) {
    modeInfoBtn.addEventListener('click', () => {
      const mode = modeInput ? modeInput.value : 'ECB';
      window.location.href = '/mode-info/' + mode;
    });
  }
  
  // Legacy support for learnModeBtn
  const learnModeBtn = document.getElementById('learnModeBtn');
  if (learnModeBtn) {
    learnModeBtn.addEventListener('click', () => {
      const mode = modeInput ? modeInput.value : 'ECB';
      window.location.href = '/mode-info/' + mode;
    });
  }

  // Key-size segmented control - visually highlight selected
  const keySegs = document.querySelectorAll('.keysize-seg .seg');
  keySegs.forEach(seg => {
    seg.addEventListener('click', (ev) => {
      keySegs.forEach(s => s.classList.remove('active'));
      seg.classList.add('active');
      const r = seg.querySelector('input[type="radio"]');
      if (r) r.checked = true;
    });
  });

  // Big encrypt/decrypt buttons: set operation hidden input then submit to inline preview
  const opEncryptToggle = document.getElementById('opEncryptToggle');
  const opDecryptToggle = document.getElementById('opDecryptToggle');
  const runPreviewBtn = document.getElementById('runPreviewBtn');
  const operationInput = document.getElementById('operationInput');
  const mainForm = document.getElementById('mainForm');
  const encryptInputs = document.getElementById('encryptInputs');
  const decryptInputs = document.getElementById('decryptInputs');
  const viewDetailsBtn = document.getElementById('viewDetailsBtn');

  const setOperation = (op) => {
    if (operationInput) operationInput.value = op;
    if (encryptInputs) encryptInputs.style.display = op === 'encrypt' ? '' : 'none';
    if (decryptInputs) decryptInputs.style.display = op === 'decrypt' ? '' : 'none';
    if (opEncryptToggle) opEncryptToggle.classList.toggle('active', op === 'encrypt');
    if (opDecryptToggle) opDecryptToggle.classList.toggle('active', op === 'decrypt');
    if (runPreviewBtn) {
      runPreviewBtn.textContent = op === 'encrypt' ? '▶ Run encrypt preview' : '▶ Run decrypt preview';
    }
  };

  if (opEncryptToggle) opEncryptToggle.addEventListener('click', () => setOperation('encrypt'));
  if (opDecryptToggle) opDecryptToggle.addEventListener('click', () => setOperation('decrypt'));

  if (runPreviewBtn) runPreviewBtn.addEventListener('click', () => {
    if (!operationInput.value) setOperation('encrypt');
    if (mainForm) {
      mainForm.action = '/';
      mainForm.submit();
    }
  });

  if (viewDetailsBtn) viewDetailsBtn.addEventListener('click', () => {
    // Use whichever operation is currently selected, defaulting to encrypt
    if (!operationInput.value) setOperation('encrypt');
    if (mainForm) {
      mainForm.action = '/encrypt';
      mainForm.submit();
    }
  });

  // Set initial visibility based on the current operation value
  if (operationInput && operationInput.value) {
    setOperation(operationInput.value);
  }

  // Initialize visibility based on default active mode tab
  const activeTab = document.querySelector('.mode-tab.active');
  if (activeTab) {
    const ev = new Event('click');
    activeTab.dispatchEvent(ev);
  }

  // Result page: hide all step grids by default and wire per-block show/hide
  const grids = document.querySelectorAll('.states-grid');
  grids.forEach(g => g.style.display = 'none');

  const toggleSteps = document.getElementById('toggleSteps');
  if (toggleSteps) {
    toggleSteps.addEventListener('click', () => {
      grids.forEach(g => {
        g.style.display = (g.style.display === 'none') ? '' : 'none';
      });
    });
  }

  // Per-block show/hide buttons (always wired)
  const showBtns = document.querySelectorAll('.show-steps-btn');
  showBtns.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const idx = btn.dataset.blockIndex;
      const block = document.querySelector('.block[data-block-index="' + idx + '"]');
      if (!block) return;
      const grid = block.querySelector('.states-grid');
      if (!grid) return;
      const isHidden = grid.style.display === 'none' || grid.style.display === '';
      grid.style.display = isHidden ? 'flex' : 'none';
      btn.textContent = isHidden ? 'Hide AES Steps' : 'Show AES Steps';
    });
  });

  // Show mode operations button
  const showModeOpsBtns = document.querySelectorAll('.show-mode-ops-btn');
  showModeOpsBtns.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const idx = btn.dataset.blockIndex;
      const container = document.querySelector('[data-mode-ops="' + idx + '"]');
      if (!container) return;
      const isHidden = container.style.display === 'none' || container.style.display === '';
      container.style.display = isHidden ? 'block' : 'none';
      btn.textContent = isHidden ? 'Hide Mode Operations' : 'Show Mode Operations';
    });
  });

  // Block division card behaviors: copy and expand
  const copyPlainBtns = document.querySelectorAll('.copy-plain');
  const copyCipherBtns = document.querySelectorAll('.copy-cipher');
  const toggleDetailBtns = document.querySelectorAll('.toggle-detail');

  copyPlainBtns.forEach(b => b.addEventListener('click', (e) => {
    const hex = b.dataset.hex || '';
    navigator.clipboard && navigator.clipboard.writeText(hex);
    b.textContent = 'Copied';
    setTimeout(() => b.textContent = 'Copy Plain', 1200);
  }));

  copyCipherBtns.forEach(b => b.addEventListener('click', (e) => {
    const hex = b.dataset.hex || '';
    navigator.clipboard && navigator.clipboard.writeText(hex);
    b.textContent = 'Copied';
    setTimeout(() => b.textContent = 'Copy Cipher', 1200);
  }));

  toggleDetailBtns.forEach(b => b.addEventListener('click', (e) => {
    const idx = b.dataset.blockIndex;
    const card = document.querySelector('.block-card[data-block-index="' + idx + '"]');
    if (!card) return;
    const detail = card.querySelector('.card-detail');
    if (!detail) return;
    const showing = detail.style.display !== 'none';
    detail.style.display = showing ? 'none' : '';
    b.textContent = showing ? 'Show' : 'Hide';
  }));

  // Round key toggle buttons
  const rkToggleBtns = document.querySelectorAll('.rk-toggle-btn');
  rkToggleBtns.forEach(btn => btn.addEventListener('click', (e) => {
    const round = btn.dataset.round;
    const stepsDiv = document.querySelector('[data-round-steps="' + round + '"]');
    if (!stepsDiv) return;
    const showing = stepsDiv.style.display !== 'none';
    stepsDiv.style.display = showing ? 'none' : '';
    btn.classList.toggle('active', !showing);
    btn.innerHTML = showing 
      ? '<span class="toggle-icon">▼</span> Show' 
      : '<span class="toggle-icon">▼</span> Hide';
  }));
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', setHandlers);
} else {
  setHandlers();
}
