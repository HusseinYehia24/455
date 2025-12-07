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
  modeTabs.forEach(t => t.addEventListener('click', (e) => {
    modeTabs.forEach(x => x.classList.remove('active'));
    e.currentTarget.classList.add('active');
    // also update hidden select if present
    if (modeInput) modeInput.value = e.currentTarget.dataset.mode;
    // show/hide IV and counter controls depending on mode
    const mode = e.currentTarget.dataset.mode;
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

  // Big encrypt/decrypt buttons: set operation hidden input then submit
  const encryptBtn = document.getElementById('encryptBtn');
  const decryptBtn = document.getElementById('decryptBtn');
  const operationInput = document.getElementById('operationInput');
  const mainForm = document.getElementById('mainForm');
  if (encryptBtn) encryptBtn.addEventListener('click', () => { operationInput.value = 'encrypt'; mainForm.submit(); });
  if (decryptBtn) decryptBtn.addEventListener('click', () => { operationInput.value = 'decrypt'; mainForm.submit(); });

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
      const hidden = grid.style.display === 'none';
      grid.style.display = hidden ? '' : 'none';
      btn.textContent = hidden ? 'Hide Steps' : 'Show Steps';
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
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', setHandlers);
} else {
  setHandlers();
}
