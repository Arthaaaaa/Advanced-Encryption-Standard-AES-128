/**
 * AES-128 Simulator — UI Logic
 * Handles input, rendering State Matrices, collapsible sections, and interactions.
 */

document.addEventListener('DOMContentLoaded', () => {
  // ========================
  // DOM Elements
  // ========================
  const plaintextInput = document.getElementById('plaintext-input');
  const keyInput = document.getElementById('key-input');
  const formatBtnText = document.getElementById('format-text');
  const formatBtnHex = document.getElementById('format-hex');
  const modeToggle = document.getElementById('mode-toggle');
  const modeLabelEncrypt = document.getElementById('mode-encrypt');
  const modeLabelDecrypt = document.getElementById('mode-decrypt');
  const processBtn = document.getElementById('process-btn');
  const resetBtn = document.getElementById('reset-btn');
  const outputSection = document.getElementById('output-section');
  const outputValue = document.getElementById('output-value');
  const outputLabel = document.getElementById('output-label');
  const copyBtn = document.getElementById('copy-btn');
  const copyToast = document.getElementById('copy-toast');
  const processSection = document.getElementById('process-section');
  const processTitle = document.getElementById('process-title-text');
  const keyExpansionContainer = document.getElementById('key-expansion-container');
  const roundsContainer = document.getElementById('rounds-container');
  const toggleAllBtn = document.getElementById('toggle-all-btn');
  const plaintextError = document.getElementById('plaintext-error');
  const keyError = document.getElementById('key-error');

  // ========================
  // State
  // ========================
  let isDecryptMode = false;
  let isHexFormat = false; // default: text format
  let allExpanded = false;

  // ========================
  // Format Toggle
  // ========================
  formatBtnText.addEventListener('click', () => {
    isHexFormat = false;
    formatBtnText.classList.add('active');
    formatBtnHex.classList.remove('active');
    plaintextInput.placeholder = 'Enter text (max 16 chars)';
    plaintextInput.maxLength = 16;
  });

  formatBtnHex.addEventListener('click', () => {
    isHexFormat = true;
    formatBtnHex.classList.add('active');
    formatBtnText.classList.remove('active');
    plaintextInput.placeholder = 'Enter 32 hex characters (e.g. 00112233...)';
    plaintextInput.maxLength = 32;
  });

  // ========================
  // Mode Toggle (Encrypt / Decrypt)
  // ========================
  modeToggle.addEventListener('click', () => {
    isDecryptMode = !isDecryptMode;
    modeToggle.classList.toggle('decrypt', isDecryptMode);
    modeLabelEncrypt.classList.toggle('active', !isDecryptMode);
    modeLabelDecrypt.classList.toggle('active', isDecryptMode);
    processBtn.textContent = isDecryptMode ? '🔓 Decrypt' : '🔒 Encrypt';
    document.getElementById('plaintext-label').textContent = isDecryptMode ? 'CIPHERTEXT' : 'PLAINTEXT';
    plaintextInput.placeholder = isDecryptMode
      ? (isHexFormat ? 'Enter 32 hex characters' : 'Enter ciphertext hex (32 chars)')
      : (isHexFormat ? 'Enter 32 hex characters (e.g. 00112233...)' : 'Enter text (max 16 chars)');

    // In decrypt mode, force hex format
    if (isDecryptMode) {
      isHexFormat = true;
      formatBtnHex.classList.add('active');
      formatBtnText.classList.remove('active');
      plaintextInput.placeholder = 'Enter 32 hex characters';
      plaintextInput.maxLength = 32;
    }
  });

  // ========================
  // Input Validation
  // ========================
  function validateHex(value, length) {
    const hexRegex = /^[0-9a-fA-F]+$/;
    if (!value) return 'Field is required';
    if (!hexRegex.test(value)) return 'Only hexadecimal characters (0-9, A-F) allowed';
    if (value.length !== length) return `Must be exactly ${length} hex characters (${length/2} bytes)`;
    return null;
  }

  function validateInputs() {
    let valid = true;

    // Validate plaintext/ciphertext
    if (isHexFormat || isDecryptMode) {
      const ptError = validateHex(plaintextInput.value, 32);
      if (ptError) {
        plaintextError.textContent = ptError;
        plaintextError.classList.add('visible');
        plaintextInput.classList.add('error');
        valid = false;
      } else {
        plaintextError.classList.remove('visible');
        plaintextInput.classList.remove('error');
      }
    } else {
      // Text mode
      if (!plaintextInput.value) {
        plaintextError.textContent = 'Field is required';
        plaintextError.classList.add('visible');
        plaintextInput.classList.add('error');
        valid = false;
      } else if (plaintextInput.value.length > 16) {
        plaintextError.textContent = 'Maximum 16 characters';
        plaintextError.classList.add('visible');
        plaintextInput.classList.add('error');
        valid = false;
      } else {
        plaintextError.classList.remove('visible');
        plaintextInput.classList.remove('error');
      }
    }

    // Validate key
    const kError = validateHex(keyInput.value, 32);
    if (kError) {
      keyError.textContent = kError;
      keyError.classList.add('visible');
      keyInput.classList.add('error');
      valid = false;
    } else {
      keyError.classList.remove('visible');
      keyInput.classList.remove('error');
    }

    return valid;
  }

  // ========================
  // Process Button
  // ========================
  processBtn.addEventListener('click', () => {
    if (!validateInputs()) return;

    let inputHex;
    if (isHexFormat || isDecryptMode) {
      inputHex = plaintextInput.value.toLowerCase();
    } else {
      inputHex = AES.textToHex(plaintextInput.value);
    }
    const keyHex = keyInput.value.toLowerCase();

    let result;
    if (isDecryptMode) {
      result = AES.decrypt(inputHex, keyHex);
    } else {
      result = AES.encrypt(inputHex, keyHex);
    }

    // Show output
    outputLabel.textContent = isDecryptMode ? 'Decrypted Plaintext (Hex)' : 'Ciphertext (Hex)';
    outputValue.textContent = result.result.toUpperCase();
    outputSection.classList.add('visible');

    // Show process
    processTitle.textContent = isDecryptMode ? 'Decryption Process' : 'Encryption Process';
    renderKeyExpansion(result.keyExpansion);
    renderRounds(result.roundDetails);
    processSection.classList.add('visible');

    // Scroll to output
    outputSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  // ========================
  // Reset Button
  // ========================
  resetBtn.addEventListener('click', () => {
    plaintextInput.value = '';
    keyInput.value = '';
    plaintextError.classList.remove('visible');
    keyError.classList.remove('visible');
    plaintextInput.classList.remove('error');
    keyInput.classList.remove('error');
    outputSection.classList.remove('visible');
    processSection.classList.remove('visible');
    keyExpansionContainer.innerHTML = '';
    roundsContainer.innerHTML = '';
  });

  // ========================
  // Copy to Clipboard
  // ========================
  copyBtn.addEventListener('click', () => {
    const text = outputValue.textContent;
    navigator.clipboard.writeText(text).then(() => {
      copyToast.classList.add('show');
      setTimeout(() => copyToast.classList.remove('show'), 2000);
    });
  });

  // ========================
  // Toggle All Sections
  // ========================
  toggleAllBtn.addEventListener('click', () => {
    allExpanded = !allExpanded;
    const sections = document.querySelectorAll('.round-section');
    sections.forEach(s => {
      if (allExpanded) {
        s.classList.add('open');
      } else {
        s.classList.remove('open');
      }
    });
    toggleAllBtn.textContent = allExpanded ? '⊖ Collapse All' : '⊕ Expand All';
  });

  // ========================
  // Render State Matrix as HTML table
  // ========================
  function renderStateMatrix(state, label) {
    const wrapper = document.createElement('div');
    wrapper.className = 'state-matrix-wrapper';

    if (label) {
      const lbl = document.createElement('div');
      lbl.className = 'state-matrix-label';
      lbl.textContent = label;
      wrapper.appendChild(lbl);
    }

    const table = document.createElement('table');
    table.className = 'state-matrix';

    for (let r = 0; r < 4; r++) {
      const tr = document.createElement('tr');
      for (let c = 0; c < 4; c++) {
        const td = document.createElement('td');
        td.textContent = AES.toHex(state[r][c]);
        tr.appendChild(td);
      }
      table.appendChild(tr);
    }

    wrapper.appendChild(table);
    return wrapper;
  }

  // ========================
  // Render arrow between matrices
  // ========================
  function renderArrow() {
    const arrow = document.createElement('div');
    arrow.className = 'state-arrow';
    arrow.textContent = '→';
    return arrow;
  }

  // ========================
  // Render Operation Block
  // ========================
  function renderOperation(op) {
    const block = document.createElement('div');
    block.className = `operation-block ${op.opClass}`;

    // Operation name
    const nameDiv = document.createElement('div');
    nameDiv.className = 'operation-name';
    nameDiv.innerHTML = `<span class="operation-dot"></span> ${op.name}`;
    block.appendChild(nameDiv);

    // State matrices
    const matrices = document.createElement('div');
    matrices.className = 'state-matrices';

    if (op.single) {
      // Single state (e.g., initial input)
      matrices.classList.add('single');
      matrices.appendChild(renderStateMatrix(op.after, 'State'));
    } else {
      // Before → After
      matrices.appendChild(renderStateMatrix(op.before, 'Before'));
      matrices.appendChild(renderArrow());
      matrices.appendChild(renderStateMatrix(op.after, 'After'));
    }

    block.appendChild(matrices);

    // Show round key if present
    if (op.roundKey) {
      const rkDiv = document.createElement('div');
      rkDiv.className = 'state-matrices single';
      rkDiv.style.marginTop = '0.75rem';
      rkDiv.appendChild(renderStateMatrix(op.roundKey, 'Round Key'));
      block.appendChild(rkDiv);
    }

    return block;
  }

  // ========================
  // Create Collapsible Section
  // ========================
  function createCollapsibleSection(badgeText, badgeClass, labelText, contentFn) {
    const section = document.createElement('div');
    section.className = 'round-section';

    // Header
    const header = document.createElement('div');
    header.className = 'round-header';
    header.innerHTML = `
      <div class="round-header-left">
        <span class="round-badge ${badgeClass}">${badgeText}</span>
        <span class="round-label">${labelText}</span>
      </div>
      <span class="round-chevron">▼</span>
    `;
    header.addEventListener('click', () => {
      section.classList.toggle('open');
    });

    section.appendChild(header);

    // Body
    const body = document.createElement('div');
    body.className = 'round-body';
    const content = document.createElement('div');
    content.className = 'round-content';
    contentFn(content);
    body.appendChild(content);
    section.appendChild(body);

    return section;
  }

  // ========================
  // Render Key Expansion
  // ========================
  function renderKeyExpansion(keyExp) {
    keyExpansionContainer.innerHTML = '';

    const section = createCollapsibleSection(
      '🔑', '', 'Key Expansion',
      (content) => {
        // Show all 11 round keys
        for (let r = 0; r <= 10; r++) {
          const rkBlock = document.createElement('div');
          rkBlock.className = 'key-round-key';

          const nameDiv = document.createElement('div');
          nameDiv.className = 'operation-name';
          nameDiv.innerHTML = `<span class="operation-dot"></span> Round Key ${r} (RK${r})`;
          rkBlock.appendChild(nameDiv);

          // Words for this round key
          const wordGrid = document.createElement('div');
          wordGrid.className = 'word-grid';
          for (let w = 0; w < 4; w++) {
            const wordIdx = r * 4 + w;
            const wordItem = document.createElement('div');
            wordItem.className = 'word-item';
            wordItem.innerHTML = `
              <span class="word-label">W[${wordIdx}]</span>
              <span class="word-value">${keyExp.words[wordIdx].map(b => AES.toHex(b)).join(' ')}</span>
            `;
            wordGrid.appendChild(wordItem);
          }
          rkBlock.appendChild(wordGrid);

          // G-function details if applicable
          if (r > 0) {
            const gDetail = keyExp.gFunctionDetails.find(g => g.round === r);
            if (gDetail) {
              const gDiv = document.createElement('div');
              gDiv.className = 'g-function-detail';
              gDiv.innerHTML = `
                <div class="g-step"><span class="g-step-label">Original:</span> ${gDetail.original.map(b => AES.toHex(b)).join(' ')}</div>
                <div class="g-step"><span class="g-step-label">RotWord:</span> ${gDetail.rotWord.map(b => AES.toHex(b)).join(' ')}</div>
                <div class="g-step"><span class="g-step-label">SubWord:</span> ${gDetail.subWord.map(b => AES.toHex(b)).join(' ')}</div>
                <div class="g-step"><span class="g-step-label">Rcon[${r}]:</span> ${gDetail.rcon.map(b => AES.toHex(b)).join(' ')}</div>
                <div class="g-step"><span class="g-step-label">After g():</span> ${gDetail.afterRcon.map(b => AES.toHex(b)).join(' ')}</div>
              `;
              rkBlock.appendChild(gDiv);
            }
          }

          // Round key state matrix
          const matDiv = document.createElement('div');
          matDiv.className = 'state-matrices single';
          matDiv.style.marginTop = '0.75rem';
          matDiv.appendChild(renderStateMatrix(keyExp.roundKeys[r], `RK${r} Matrix`));
          rkBlock.appendChild(matDiv);

          content.appendChild(rkBlock);
        }
      }
    );

    section.classList.add('key-expansion-section');
    keyExpansionContainer.appendChild(section);
  }

  // ========================
  // Render All Rounds
  // ========================
  function renderRounds(roundDetails) {
    roundsContainer.innerHTML = '';

    roundDetails.forEach((rd) => {
      let badgeClass = 'round-normal';
      let badgeText = `R${rd.round}`;

      if (rd.round === 0) {
        badgeClass = 'initial';
        badgeText = 'R0';
      } else if (rd.round === 10) {
        badgeClass = 'round-final';
        badgeText = 'R10';
      }

      const section = createCollapsibleSection(
        badgeText, badgeClass, rd.label,
        (content) => {
          rd.operations.forEach(op => {
            content.appendChild(renderOperation(op));
          });
        }
      );

      roundsContainer.appendChild(section);
    });
  }

  // ========================
  // Auto-uppercase hex inputs
  // ========================
  keyInput.addEventListener('input', () => {
    keyInput.value = keyInput.value.replace(/[^0-9a-fA-F]/g, '');
  });

  plaintextInput.addEventListener('input', () => {
    if (isHexFormat || isDecryptMode) {
      plaintextInput.value = plaintextInput.value.replace(/[^0-9a-fA-F]/g, '');
    }
  });
});
