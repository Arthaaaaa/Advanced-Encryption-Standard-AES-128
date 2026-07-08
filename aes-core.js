/**
 * AES-128 Core Implementation
 * Pure JavaScript — No external libraries
 * 
 * Implements:
 * - Key Expansion (W[0]–W[43], 11 Round Keys)
 * - Encryption: SubBytes, ShiftRows, MixColumns, AddRoundKey (10 rounds)
 * - Decryption: InvSubBytes, InvShiftRows, InvMixColumns, AddRoundKey (10 rounds)
 * - All operations in GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)
 * 
 * Every function logs intermediate states for step-by-step visualization.
 */

const AES = (() => {
  // ========================
  // AES S-Box (SubBytes)
  // ========================
  const SBOX = [
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16
  ];

  // ========================
  // AES Inverse S-Box (InvSubBytes)
  // ========================
  const INV_SBOX = [
    0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB,
    0x7C,0xE3,0x39,0x82,0x9B,0x2F,0xFF,0x87,0x34,0x8E,0x43,0x44,0xC4,0xDE,0xE9,0xCB,
    0x54,0x7B,0x94,0x32,0xA6,0xC2,0x23,0x3D,0xEE,0x4C,0x95,0x0B,0x42,0xFA,0xC3,0x4E,
    0x08,0x2E,0xA1,0x66,0x28,0xD9,0x24,0xB2,0x76,0x5B,0xA2,0x49,0x6D,0x8B,0xD1,0x25,
    0x72,0xF8,0xF6,0x64,0x86,0x68,0x98,0x16,0xD4,0xA4,0x5C,0xCC,0x5D,0x65,0xB6,0x92,
    0x6C,0x70,0x48,0x50,0xFD,0xED,0xB9,0xDA,0x5E,0x15,0x46,0x57,0xA7,0x8D,0x9D,0x84,
    0x90,0xD8,0xAB,0x00,0x8C,0xBC,0xD3,0x0A,0xF7,0xE4,0x58,0x05,0xB8,0xB3,0x45,0x06,
    0xD0,0x2C,0x1E,0x8F,0xCA,0x3F,0x0F,0x02,0xC1,0xAF,0xBD,0x03,0x01,0x13,0x8A,0x6B,
    0x3A,0x91,0x11,0x41,0x4F,0x67,0xDC,0xEA,0x97,0xF2,0xCF,0xCE,0xF0,0xB4,0xE6,0x73,
    0x96,0xAC,0x74,0x22,0xE7,0xAD,0x35,0x85,0xE2,0xF9,0x37,0xE8,0x1C,0x75,0xDF,0x6E,
    0x47,0xF1,0x1A,0x71,0x1D,0x29,0xC5,0x89,0x6F,0xB7,0x62,0x0E,0xAA,0x18,0xBE,0x1B,
    0xFC,0x56,0x3E,0x4B,0xC6,0xD2,0x79,0x20,0x9A,0xDB,0xC0,0xFE,0x78,0xCD,0x5A,0xF4,
    0x1F,0xDD,0xA8,0x33,0x88,0x07,0xC7,0x31,0xB1,0x12,0x10,0x59,0x27,0x80,0xEC,0x5F,
    0x60,0x51,0x7F,0xA9,0x19,0xB5,0x4A,0x0D,0x2D,0xE5,0x7A,0x9F,0x93,0xC9,0x9C,0xEF,
    0xA0,0xE0,0x3B,0x4D,0xAE,0x2A,0xF5,0xB0,0xC8,0xEB,0xBB,0x3C,0x83,0x53,0x99,0x61,
    0x17,0x2B,0x04,0x7E,0xBA,0x77,0xD6,0x26,0xE1,0x69,0x14,0x63,0x55,0x21,0x0C,0x7D
  ];

  // ========================
  // Round Constants (Rcon)
  // ========================
  const RCON = [
    [0x01, 0x00, 0x00, 0x00],
    [0x02, 0x00, 0x00, 0x00],
    [0x04, 0x00, 0x00, 0x00],
    [0x08, 0x00, 0x00, 0x00],
    [0x10, 0x00, 0x00, 0x00],
    [0x20, 0x00, 0x00, 0x00],
    [0x40, 0x00, 0x00, 0x00],
    [0x80, 0x00, 0x00, 0x00],
    [0x1B, 0x00, 0x00, 0x00],
    [0x36, 0x00, 0x00, 0x00]
  ];

  // ========================
  // Galois Field GF(2^8) Multiplication
  // Irreducible polynomial: x^8 + x^4 + x^3 + x + 1 = 0x11B
  // ========================
  function gmul(a, b) {
    let result = 0;
    let aa = a;
    let bb = b;
    for (let i = 0; i < 8; i++) {
      if (bb & 1) {
        result ^= aa;
      }
      const hiBit = aa & 0x80;
      aa = (aa << 1) & 0xFF;
      if (hiBit) {
        aa ^= 0x1B; // reduction by x^8 + x^4 + x^3 + x + 1
      }
      bb >>= 1;
    }
    return result;
  }

  // ========================
  // Utility: Clone a 4x4 state
  // ========================
  function cloneState(state) {
    return state.map(row => [...row]);
  }

  // ========================
  // Utility: Convert flat 16-byte array to 4x4 state (column-major)
  // AES state is filled column by column:
  //  [0  4  8  12]
  //  [1  5  9  13]
  //  [2  6  10 14]
  //  [3  7  11 15]
  // ========================
  function bytesToState(bytes) {
    const state = [[], [], [], []];
    for (let col = 0; col < 4; col++) {
      for (let row = 0; row < 4; row++) {
        state[row][col] = bytes[col * 4 + row];
      }
    }
    return state;
  }

  // ========================
  // Utility: Convert 4x4 state back to flat 16-byte array (column-major)
  // ========================
  function stateToBytes(state) {
    const bytes = new Array(16);
    for (let col = 0; col < 4; col++) {
      for (let row = 0; row < 4; row++) {
        bytes[col * 4 + row] = state[row][col];
      }
    }
    return bytes;
  }

  // ========================
  // Utility: Hex string to byte array
  // ========================
  function hexToBytes(hex) {
    const bytes = [];
    for (let i = 0; i < hex.length; i += 2) {
      bytes.push(parseInt(hex.substr(i, 2), 16));
    }
    return bytes;
  }

  // ========================
  // Utility: Byte array to hex string
  // ========================
  function bytesToHex(bytes) {
    return bytes.map(b => b.toString(16).padStart(2, '0')).join('');
  }

  // ========================
  // Utility: Format byte as 2-digit hex
  // ========================
  function toHex(byte) {
    return byte.toString(16).padStart(2, '0').toUpperCase();
  }

  // ========================
  // KEY EXPANSION
  // ========================
  function keyExpansion(keyBytes) {
    const Nk = 4;  // key length in 32-bit words
    const Nr = 10; // number of rounds
    const Nb = 4;  // block size in 32-bit words
    const totalWords = Nb * (Nr + 1); // 44 words

    // Initialize words array
    const W = new Array(totalWords);
    const gFunctionDetails = [];

    // First 4 words come directly from the key
    for (let i = 0; i < Nk; i++) {
      W[i] = [keyBytes[4*i], keyBytes[4*i+1], keyBytes[4*i+2], keyBytes[4*i+3]];
    }

    // Generate remaining words
    for (let i = Nk; i < totalWords; i++) {
      let temp = [...W[i - 1]];

      if (i % Nk === 0) {
        const roundIdx = (i / Nk) - 1;
        const original = [...temp];

        // RotWord: rotate left by 1
        const rotWord = [temp[1], temp[2], temp[3], temp[0]];

        // SubWord: apply S-Box to each byte
        const subWord = rotWord.map(b => SBOX[b]);

        // XOR with Rcon
        const afterRcon = subWord.map((b, j) => b ^ RCON[roundIdx][j]);

        temp = afterRcon;

        gFunctionDetails.push({
          round: roundIdx + 1,
          wordIndex: i,
          original: original,
          rotWord: rotWord,
          subWord: subWord,
          rcon: RCON[roundIdx],
          afterRcon: afterRcon
        });
      }

      // W[i] = W[i-Nk] XOR temp
      W[i] = W[i - Nk].map((b, j) => b ^ temp[j]);
    }

    // Extract round keys as 4x4 states
    const roundKeys = [];
    for (let r = 0; r <= Nr; r++) {
      const keyState = [[], [], [], []];
      for (let col = 0; col < 4; col++) {
        for (let row = 0; row < 4; row++) {
          keyState[row][col] = W[r * 4 + col][row];
        }
      }
      roundKeys.push(keyState);
    }

    return {
      words: W,
      roundKeys: roundKeys,
      gFunctionDetails: gFunctionDetails
    };
  }

  // ========================
  // SubBytes
  // ========================
  function subBytes(state) {
    const result = cloneState(state);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        result[r][c] = SBOX[state[r][c]];
      }
    }
    return result;
  }

  // ========================
  // InvSubBytes
  // ========================
  function invSubBytes(state) {
    const result = cloneState(state);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        result[r][c] = INV_SBOX[state[r][c]];
      }
    }
    return result;
  }

  // ========================
  // ShiftRows
  // Row 0: no shift
  // Row 1: shift left by 1
  // Row 2: shift left by 2
  // Row 3: shift left by 3
  // ========================
  function shiftRows(state) {
    const result = cloneState(state);
    // Row 1: shift left by 1
    result[1] = [state[1][1], state[1][2], state[1][3], state[1][0]];
    // Row 2: shift left by 2
    result[2] = [state[2][2], state[2][3], state[2][0], state[2][1]];
    // Row 3: shift left by 3
    result[3] = [state[3][3], state[3][0], state[3][1], state[3][2]];
    return result;
  }

  // ========================
  // InvShiftRows
  // Row 0: no shift
  // Row 1: shift right by 1
  // Row 2: shift right by 2
  // Row 3: shift right by 3
  // ========================
  function invShiftRows(state) {
    const result = cloneState(state);
    // Row 1: shift right by 1
    result[1] = [state[1][3], state[1][0], state[1][1], state[1][2]];
    // Row 2: shift right by 2
    result[2] = [state[2][2], state[2][3], state[2][0], state[2][1]];
    // Row 3: shift right by 3
    result[3] = [state[3][1], state[3][2], state[3][3], state[3][0]];
    return result;
  }

  // ========================
  // MixColumns
  // Matrix multiplication in GF(2^8):
  // [02 03 01 01]
  // [01 02 03 01]
  // [01 01 02 03]
  // [03 01 01 02]
  // ========================
  function mixColumns(state) {
    const result = [[], [], [], []];
    for (let c = 0; c < 4; c++) {
      result[0][c] = gmul(0x02, state[0][c]) ^ gmul(0x03, state[1][c]) ^ state[2][c] ^ state[3][c];
      result[1][c] = state[0][c] ^ gmul(0x02, state[1][c]) ^ gmul(0x03, state[2][c]) ^ state[3][c];
      result[2][c] = state[0][c] ^ state[1][c] ^ gmul(0x02, state[2][c]) ^ gmul(0x03, state[3][c]);
      result[3][c] = gmul(0x03, state[0][c]) ^ state[1][c] ^ state[2][c] ^ gmul(0x02, state[3][c]);
    }
    return result;
  }

  // ========================
  // InvMixColumns
  // Inverse matrix in GF(2^8):
  // [0E 0B 0D 09]
  // [09 0E 0B 0D]
  // [0D 09 0E 0B]
  // [0B 0D 09 0E]
  // ========================
  function invMixColumns(state) {
    const result = [[], [], [], []];
    for (let c = 0; c < 4; c++) {
      result[0][c] = gmul(0x0E, state[0][c]) ^ gmul(0x0B, state[1][c]) ^ gmul(0x0D, state[2][c]) ^ gmul(0x09, state[3][c]);
      result[1][c] = gmul(0x09, state[0][c]) ^ gmul(0x0E, state[1][c]) ^ gmul(0x0B, state[2][c]) ^ gmul(0x0D, state[3][c]);
      result[2][c] = gmul(0x0D, state[0][c]) ^ gmul(0x09, state[1][c]) ^ gmul(0x0E, state[2][c]) ^ gmul(0x0B, state[3][c]);
      result[3][c] = gmul(0x0B, state[0][c]) ^ gmul(0x0D, state[1][c]) ^ gmul(0x09, state[2][c]) ^ gmul(0x0E, state[3][c]);
    }
    return result;
  }

  // ========================
  // AddRoundKey
  // ========================
  function addRoundKey(state, roundKey) {
    const result = [[], [], [], []];
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        result[r][c] = state[r][c] ^ roundKey[r][c];
      }
    }
    return result;
  }

  // ========================
  // ENCRYPT (with full logging)
  // ========================
  function encrypt(plaintextHex, keyHex) {
    const plainBytes = hexToBytes(plaintextHex);
    const keyBytes = hexToBytes(keyHex);

    // Key Expansion
    const keyExp = keyExpansion(keyBytes);
    const roundKeys = keyExp.roundKeys;

    // Build round details
    const roundDetails = [];

    // Convert plaintext to state
    let state = bytesToState(plainBytes);
    const initialState = cloneState(state);

    // === Initial Round (Round 0): AddRoundKey with RK0 ===
    const beforeInitialARK = cloneState(state);
    state = addRoundKey(state, roundKeys[0]);
    const afterInitialARK = cloneState(state);

    roundDetails.push({
      round: 0,
      label: 'Initial Round',
      operations: [
        {
          name: 'Input State',
          opClass: 'op-initial',
          single: true,
          after: initialState
        },
        {
          name: 'AddRoundKey (⊕ RK0)',
          opClass: 'op-addroundkey',
          before: beforeInitialARK,
          roundKey: cloneState(roundKeys[0]),
          after: afterInitialARK
        }
      ]
    });

    // === Rounds 1–9 ===
    for (let round = 1; round <= 9; round++) {
      const ops = [];

      // SubBytes
      const beforeSB = cloneState(state);
      state = subBytes(state);
      const afterSB = cloneState(state);
      ops.push({ name: 'SubBytes', opClass: 'op-subbytes', before: beforeSB, after: afterSB });

      // ShiftRows
      const beforeSR = cloneState(state);
      state = shiftRows(state);
      const afterSR = cloneState(state);
      ops.push({ name: 'ShiftRows', opClass: 'op-shiftrows', before: beforeSR, after: afterSR });

      // MixColumns
      const beforeMC = cloneState(state);
      state = mixColumns(state);
      const afterMC = cloneState(state);
      ops.push({ name: 'MixColumns', opClass: 'op-mixcolumns', before: beforeMC, after: afterMC });

      // AddRoundKey
      const beforeARK = cloneState(state);
      state = addRoundKey(state, roundKeys[round]);
      const afterARK = cloneState(state);
      ops.push({
        name: `AddRoundKey (⊕ RK${round})`,
        opClass: 'op-addroundkey',
        before: beforeARK,
        roundKey: cloneState(roundKeys[round]),
        after: afterARK
      });

      roundDetails.push({
        round: round,
        label: `Round ${round}`,
        operations: ops
      });
    }

    // === Round 10 (Final Round — no MixColumns) ===
    {
      const ops = [];

      // SubBytes
      const beforeSB = cloneState(state);
      state = subBytes(state);
      const afterSB = cloneState(state);
      ops.push({ name: 'SubBytes', opClass: 'op-subbytes', before: beforeSB, after: afterSB });

      // ShiftRows
      const beforeSR = cloneState(state);
      state = shiftRows(state);
      const afterSR = cloneState(state);
      ops.push({ name: 'ShiftRows', opClass: 'op-shiftrows', before: beforeSR, after: afterSR });

      // AddRoundKey (no MixColumns)
      const beforeARK = cloneState(state);
      state = addRoundKey(state, roundKeys[10]);
      const afterARK = cloneState(state);
      ops.push({
        name: 'AddRoundKey (⊕ RK10)',
        opClass: 'op-addroundkey',
        before: beforeARK,
        roundKey: cloneState(roundKeys[10]),
        after: afterARK
      });

      roundDetails.push({
        round: 10,
        label: 'Round 10 (Final)',
        operations: ops
      });
    }

    // Final ciphertext
    const cipherBytes = stateToBytes(state);
    const ciphertextHex = bytesToHex(cipherBytes);

    return {
      result: ciphertextHex,
      roundDetails: roundDetails,
      keyExpansion: keyExp,
      finalState: cloneState(state)
    };
  }

  // ========================
  // DECRYPT (with full logging)
  // ========================
  function decrypt(ciphertextHex, keyHex) {
    const cipherBytes = hexToBytes(ciphertextHex);
    const keyBytes = hexToBytes(keyHex);

    // Key Expansion
    const keyExp = keyExpansion(keyBytes);
    const roundKeys = keyExp.roundKeys;

    // Build round details
    const roundDetails = [];

    // Convert ciphertext to state
    let state = bytesToState(cipherBytes);
    const initialState = cloneState(state);

    // === Initial Round: AddRoundKey with RK10 ===
    const beforeInitialARK = cloneState(state);
    state = addRoundKey(state, roundKeys[10]);
    const afterInitialARK = cloneState(state);

    roundDetails.push({
      round: 0,
      label: 'Initial Round',
      operations: [
        {
          name: 'Input Ciphertext',
          opClass: 'op-initial',
          single: true,
          after: initialState
        },
        {
          name: 'AddRoundKey (⊕ RK10)',
          opClass: 'op-addroundkey',
          before: beforeInitialARK,
          roundKey: cloneState(roundKeys[10]),
          after: afterInitialARK
        }
      ]
    });

    // === Rounds 9 down to 1 ===
    for (let round = 9; round >= 1; round--) {
      const ops = [];
      const displayRound = 10 - round; // display as round 1,2,...,9

      // InvShiftRows
      const beforeISR = cloneState(state);
      state = invShiftRows(state);
      const afterISR = cloneState(state);
      ops.push({ name: 'InvShiftRows', opClass: 'op-invshiftrows', before: beforeISR, after: afterISR });

      // InvSubBytes
      const beforeISB = cloneState(state);
      state = invSubBytes(state);
      const afterISB = cloneState(state);
      ops.push({ name: 'InvSubBytes', opClass: 'op-invsubbytes', before: beforeISB, after: afterISB });

      // AddRoundKey
      const beforeARK = cloneState(state);
      state = addRoundKey(state, roundKeys[round]);
      const afterARK = cloneState(state);
      ops.push({
        name: `AddRoundKey (⊕ RK${round})`,
        opClass: 'op-addroundkey',
        before: beforeARK,
        roundKey: cloneState(roundKeys[round]),
        after: afterARK
      });

      // InvMixColumns
      const beforeIMC = cloneState(state);
      state = invMixColumns(state);
      const afterIMC = cloneState(state);
      ops.push({ name: 'InvMixColumns', opClass: 'op-invmixcolumns', before: beforeIMC, after: afterIMC });

      roundDetails.push({
        round: displayRound,
        label: `Round ${displayRound} (Inv Round ${round})`,
        operations: ops
      });
    }

    // === Final Round (Inv Round 0): InvShiftRows, InvSubBytes, AddRoundKey with RK0 ===
    {
      const ops = [];

      // InvShiftRows
      const beforeISR = cloneState(state);
      state = invShiftRows(state);
      const afterISR = cloneState(state);
      ops.push({ name: 'InvShiftRows', opClass: 'op-invshiftrows', before: beforeISR, after: afterISR });

      // InvSubBytes
      const beforeISB = cloneState(state);
      state = invSubBytes(state);
      const afterISB = cloneState(state);
      ops.push({ name: 'InvSubBytes', opClass: 'op-invsubbytes', before: beforeISB, after: afterISB });

      // AddRoundKey with RK0
      const beforeARK = cloneState(state);
      state = addRoundKey(state, roundKeys[0]);
      const afterARK = cloneState(state);
      ops.push({
        name: 'AddRoundKey (⊕ RK0)',
        opClass: 'op-addroundkey',
        before: beforeARK,
        roundKey: cloneState(roundKeys[0]),
        after: afterARK
      });

      roundDetails.push({
        round: 10,
        label: 'Round 10 (Final Inv Round)',
        operations: ops
      });
    }

    // Final plaintext
    const plainBytes = stateToBytes(state);
    const plaintextHex = bytesToHex(plainBytes);

    return {
      result: plaintextHex,
      roundDetails: roundDetails,
      keyExpansion: keyExp,
      finalState: cloneState(state)
    };
  }

  // ========================
  // Text to hex conversion (with zero padding to 16 bytes)
  // ========================
  function textToHex(text) {
    let hex = '';
    for (let i = 0; i < text.length && i < 16; i++) {
      hex += text.charCodeAt(i).toString(16).padStart(2, '0');
    }
    // Pad to 32 hex chars (16 bytes)
    while (hex.length < 32) {
      hex += '00';
    }
    return hex;
  }

  // ========================
  // Hex to text conversion
  // ========================
  function hexToText(hex) {
    let text = '';
    for (let i = 0; i < hex.length; i += 2) {
      const code = parseInt(hex.substr(i, 2), 16);
      if (code > 0) text += String.fromCharCode(code);
    }
    return text;
  }

  // Public API
  return {
    encrypt,
    decrypt,
    keyExpansion,
    textToHex,
    hexToText,
    hexToBytes,
    bytesToHex,
    toHex,
    SBOX,
    INV_SBOX,
    RCON
  };
})();
