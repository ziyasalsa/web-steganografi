// Navigasi Tab
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(btn.dataset.tab).classList.add('active');
  });
});

const canvas = document.getElementById('hiddenCanvas');
const ctx = canvas.getContext('2d', { willReadFrequently: true });
let maxCapacityChars = 0;

// Hitung kapasitas maksimal saat gambar dipilih
document.getElementById('encodeImage').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;

  const img = await loadImage(file);
  const totalPixels = img.width * img.height;
  // 1 piksel = 3 bit (R, G, B). Dikurangi 48 byte untuk header keamanan AES & signature
  maxCapacityChars = Math.max(0, Math.floor((totalPixels * 3) / 8) - 48);

  document.getElementById('capacityInfo').textContent =
    `Resolusi: ${img.width}x${img.height} px | Kapasitas maksimal: ~${maxCapacityChars.toLocaleString('id-ID')} karakter`;
});

// Hitung jumlah karakter yang diketik
document.getElementById('secretMessage').addEventListener('input', (e) => {
  const len = new TextEncoder().encode(e.target.value).length;
  document.getElementById('charCount').textContent = `${len} byte / karakter`;
});

// 1. FUNGSI KRIPTOGRAFI: Derivasi Kunci PBKDF2 & Enkripsi AES-256-GCM
async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptPayload(plainText, password) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);

  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv },
    key,
    enc.encode(plainText)
  );
  const cipherBytes = new Uint8Array(cipherBuffer);

  // Susun paket biner: [Signature "STEG" (4B)] + [Salt (16B)] + [IV (12B)] + [Panjang Cipher (4B)] + [Ciphertext]
  const totalLength = 4 + 16 + 12 + 4 + cipherBytes.length;
  const payload = new Uint8Array(totalLength);
  const view = new DataView(payload.buffer);

  payload.set([83, 84, 69, 71], 0); // ASCII "STEG"
  payload.set(salt, 4);
  payload.set(iv, 20);
  view.setUint32(32, cipherBytes.length, false);
  payload.set(cipherBytes, 36);

  return payload;
}

async function decryptPayload(payload, password) {
  const view = new DataView(payload.buffer);
  const salt = payload.slice(4, 20);
  const iv = payload.slice(20, 32);
  const cipherLen = view.getUint32(32, false);
  const cipherBytes = payload.slice(36, 36 + cipherLen);

  const key = await deriveKey(password, salt);
  const plainBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv },
    key,
    cipherBytes
  );
  return new TextDecoder().decode(plainBuffer);
}

// 2. FUNGSI KONVERSI BIT & STEGANOGRAFI LSB
function bytesToBits(uint8Array) {
  const bits = [];
  for (let i = 0; i < uint8Array.length; i++) {
    for (let b = 7; b >= 0; b--) {
      bits.push((uint8Array[i] >> b) & 1);
    }
  }
  return bits;
}

function bitsToBytes(bits) {
  const byteCount = Math.floor(bits.length / 8);
  const bytes = new Uint8Array(byteCount);
  for (let i = 0; i < byteCount; i++) {
    let val = 0;
    for (let b = 0; b < 8; b++) {
      val = (val << 1) | bits[i * 8 + b];
    }
    bytes[i] = val;
  }
  return bytes;
}

function loadImage(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = reject;
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  });
}

function showStatus(elementId, message, isError = false) {
  const box = document.getElementById(elementId);
  box.textContent = message;
  box.className = `status-box ${isError ? 'error' : 'success'}`;
}

// PROSES ENCODE (SISIPKAN PESAN)
document.getElementById('btnEncode').addEventListener('click', async () => {
  const file = document.getElementById('encodeImage').files[0];
  const message = document.getElementById('secretMessage').value;
  const password = document.getElementById('encodePassword').value;

  if (!file || !message || !password) {
    return showStatus('encodeStatus', 'Harap lengkapi gambar, pesan rahasia, dan password.', true);
  }

  try {
    const img = await loadImage(file);
    canvas.width = img.width;
    canvas.height = img.height;
    ctx.drawImage(img, 0, 0);

    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const data = imageData.data;

    const encryptedBytes = await encryptPayload(message, password);
    const bits = bytesToBits(encryptedBytes);
    const maxBits = (data.length / 4) * 3;

    if (bits.length > maxBits) {
      return showStatus(
        'encodeStatus',
        `Pesan terlalu panjang! Butuh ${bits.length} bit, kapasitas gambar hanya ${maxBits} bit.`,
        true
      );
    }

    // Sisipkan bit ke LSB channel Red, Green, Blue
    let bitIdx = 0;
    for (let i = 0; i < data.length; i += 4) {
      data[i + 3] = 255; // Pastikan Alpha penuh agar browser tidak mengubah nilai RGB
      for (let c = 0; c < 3; c++) {
        if (bitIdx < bits.length) {
          data[i + c] = (data[i + c] & 0xFE) | bits[bitIdx];
          bitIdx++;
        }
      }
      if (bitIdx >= bits.length) break;
    }

    ctx.putImageData(imageData, 0, 0);

    // Unduh hasil sebagai PNG (Lossless)
    const link = document.createElement('a');
    link.download = 'stego-image.png';
    link.href = canvas.toDataURL('image/png');
    link.click();

    showStatus('encodeStatus', `Berhasil! ${encryptedBytes.length} byte data terenkripsi disisipkan ke stego-image.png.`);
  } catch (err) {
    showStatus('encodeStatus', 'Terjadi kesalahan saat memproses gambar: ' + err.message, true);
  }
});

// PROSES DECODE (EKSTRAK PESAN)
document.getElementById('btnDecode').addEventListener('click', async () => {
  const file = document.getElementById('decodeImage').files[0];
  const password = document.getElementById('decodePassword').value;
  const outputBox = document.getElementById('decodedOutput');
  outputBox.value = '';

  if (!file || !password) {
    return showStatus('decodeStatus', 'Harap unggah stego-image dan masukkan password.', true);
  }

  try {
    const img = await loadImage(file);
    canvas.width = img.width;
    canvas.height = img.height;
    ctx.drawImage(img, 0, 0);

    const data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
    const totalPixels = data.length / 4;
    const maxBits = totalPixels * 3;

    if (maxBits < 288) {
      return showStatus('decodeStatus', 'Gambar terlalu kecil atau tidak valid.', true);
    }

    // Baca 288 bit pertama (36 byte header)
    const headerBits = [];
    let pixelPtr = 0;
    let channelPtr = 0;

    while (headerBits.length < 288 && pixelPtr < data.length) {
      headerBits.push(data[pixelPtr + channelPtr] & 1);
      channelPtr++;
      if (channelPtr === 3) {
        channelPtr = 0;
        pixelPtr += 4;
      }
    }

    const headerBytes = bitsToBytes(headerBits);
    const signature = String.fromCharCode(...headerBytes.slice(0, 4));

    if (signature !== 'STEG') {
      return showStatus(
        'decodeStatus',
        'Tidak ditemukan pesan rahasia (gambar biasa atau bit rusak akibat kompresi).',
        true
      );
    }

    const view = new DataView(headerBytes.buffer);
    const cipherLen = view.getUint32(32, false);
    const remainingBitsNeeded = cipherLen * 8;

    if (288 + remainingBitsNeeded > maxBits) {
      return showStatus('decodeStatus', 'Data pesan terpotong atau korup.', true);
    }

    // Lanjutkan membaca bit ciphertext
    const allBits = [...headerBits];
    while (allBits.length < 288 + remainingBitsNeeded && pixelPtr < data.length) {
      allBits.push(data[pixelPtr + channelPtr] & 1);
      channelPtr++;
      if (channelPtr === 3) {
        channelPtr = 0;
        pixelPtr += 4;
      }
    }

    const fullPayload = bitsToBytes(allBits);
    const decryptedText = await decryptPayload(fullPayload, password);

    outputBox.value = decryptedText;
    showStatus('decodeStatus', 'Dekripsi berhasil! Pesan rahasia ditemukan.');
  } catch (err) {
    showStatus('decodeStatus', 'Gagal mendekripsi: Password salah atau gambar telah rusak.', true);
  }
});