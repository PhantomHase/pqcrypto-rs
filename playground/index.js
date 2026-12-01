import init, {
    ml_kem_768_keygen,
    ml_kem_768_encapsulate,
    ml_kem_768_decapsulate,
    ml_dsa_65_keygen,
    ml_dsa_65_sign,
    ml_dsa_65_verify,
    slh_dsa_128s_keygen,
    slh_dsa_128s_sign,
    slh_dsa_128s_verify
} from '../pqcrypto-wasm/pkg/pqcrypto_wasm.js';

// ============================================================================
// Encoding / Decoding Helper Functions
// ============================================================================

function hexToBytes(hex) {
    hex = hex.trim().replace(/\s+/g, '');
    if (hex.length % 2 !== 0) throw new Error("Hex string must have an even length");
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        const byte = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
        if (Number.isNaN(byte)) throw new Error("Invalid hex character");
        bytes[i] = byte;
    }
    return bytes;
}

const bytesToHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const b64ToBytes = (b64) => Uint8Array.from(atob(b64.trim().replace(/\s+/g, '')), (c) => c.charCodeAt(0));
const bytesToB64 = (bytes) => btoa(String.fromCharCode(...bytes));

function convertValue(val, targetEncoding) {
    if (!val || !val.trim()) return '';
    const trimmed = val.trim().replace(/\s+/g, '');
    const isHex = /^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0;
    try {
        if (targetEncoding === 'base64') return isHex ? bytesToB64(hexToBytes(trimmed)) : val;
        return isHex ? val : bytesToHex(b64ToBytes(trimmed));
    } catch {
        return val;
    }
}

// ============================================================================
// Input Validation Helper
// ============================================================================

function validateAndTrim(val, label, expectedByteLen) {
    if (!val || !val.trim()) {
        throw new Error(`${label} is required.`);
    }
    const trimmed = val.trim().replace(/\s+/g, '');
    let bytes;
    const isHexStr = /^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0;

    if (isHexStr) {
        try {
            bytes = hexToBytes(trimmed);
        } catch (e) {
            throw new Error(`${label} is not a valid hex string.`);
        }
    } else {
        try {
            bytes = b64ToBytes(trimmed);
        } catch (e) {
            throw new Error(`${label} must be a valid HEX or BASE64 string.`);
        }
    }

    if (bytes.length !== expectedByteLen) {
        throw new Error(`${label} length is invalid. Expected ${expectedByteLen} bytes, but got ${bytes.length} bytes.`);
    }

    return trimmed;
}

// ============================================================================
// UI Controllers & State
// ============================================================================

let currentEncoding = 'hex';

// Alert Banner Controller
const alertBanner = document.getElementById('alert-banner');
const alertMessage = document.getElementById('alert-message');
const alertClose = document.getElementById('alert-close');

function showAlert(message, type = 'error') {
    alertMessage.textContent = message;
    alertBanner.className = `alert-banner ${type}`;
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

function hideAlert() {
    alertBanner.classList.add('hidden');
}

alertClose.addEventListener('click', hideAlert);

// Tab Switching Controller
const tabButtons = document.querySelectorAll('.tab-link');
const tabPanels = document.querySelectorAll('.tab-panel');

tabButtons.forEach(btn => {
    btn.addEventListener('click', () => {
        const targetTab = btn.getAttribute('data-tab');
        
        tabButtons.forEach(b => {
            b.classList.remove('active');
            b.setAttribute('aria-selected', 'false');
        });
        tabPanels.forEach(p => p.classList.remove('active'));

        btn.classList.add('active');
        btn.setAttribute('aria-selected', 'true');
        document.getElementById(targetTab).classList.add('active');
        hideAlert();
    });
});

// Encoding Format Toggler
const encodingButtons = document.querySelectorAll('.encoding-btn');
const translatableFields = [
    'kem-pk-out', 'kem-sk-out', 'kem-pk-encap', 'kem-ct-out', 'kem-ss-encap', 'kem-sk-decap', 'kem-ct-decap', 'kem-ss-decap',
    'dsa-pk-out', 'dsa-sk-out', 'dsa-sk-sign', 'dsa-sig-out', 'dsa-pk-verify', 'dsa-sig-verify',
    'slh-pk-out', 'slh-sk-out', 'slh-sk-sign', 'slh-sig-out', 'slh-pk-verify', 'slh-sig-verify'
];

encodingButtons.forEach(btn => {
    btn.addEventListener('click', () => {
        const targetEncoding = btn.getAttribute('data-encoding');
        if (targetEncoding === currentEncoding) return;

        encodingButtons.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');

        // Translate values in all cryptographic input/output textareas
        translatableFields.forEach(id => {
            const el = document.getElementById(id);
            if (el && el.value) {
                el.value = convertValue(el.value, targetEncoding);
            }
        });

        currentEncoding = targetEncoding;
    });
});

// Copy to Clipboard Controller
const copyButtons = document.querySelectorAll('.copy-btn');
copyButtons.forEach(btn => {
    btn.addEventListener('click', async () => {
        const targetId = btn.getAttribute('data-target');
        const targetEl = document.getElementById(targetId);
        if (!targetEl || !targetEl.value) return;

        try {
            await navigator.clipboard.writeText(targetEl.value);
            
            const originalHTML = btn.innerHTML;
            btn.classList.add('copied');
            btn.innerHTML = `
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                <span class="copy-text">Copied!</span>
            `;

            setTimeout(() => {
                btn.classList.remove('copied');
                btn.innerHTML = originalHTML;
            }, 2000);
        } catch (err) {
            showAlert("Failed to copy text to clipboard.", 'error');
        }
    });
});

// ============================================================================
// WASM Cryptographic Bindings
// ============================================================================

const valOf = (id) => document.getElementById(id).value;
const setVal = (id, v) => { document.getElementById(id).value = v; };

function autofill(inputId, sourceId) {
    let val = valOf(inputId);
    if (!val.trim() && sourceId) {
        const fallback = valOf(sourceId);
        if (fallback.trim()) {
            val = fallback;
            setVal(inputId, val);
        }
    }
    return val;
}

function setVerifyStatus(statusEl, isValid) {
    statusEl.className = `verify-status ${isValid ? 'success' : 'failure'}`;
    statusEl.querySelector('.status-icon').innerHTML = isValid
        ? '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>'
        : '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
    statusEl.querySelector('.status-text').textContent = isValid ? 'Signature is VALID' : 'Signature is INVALID';
}

function withBusyButton(btn, busyText, fn) {
    btn.disabled = true;
    const originalText = btn.textContent;
    btn.textContent = busyText;
    setTimeout(() => {
        try {
            fn();
        } finally {
            btn.disabled = false;
            btn.textContent = originalText;
        }
    }, 50);
}

const formatKey = (v) => (currentEncoding === 'base64' ? convertValue(v, 'base64') : v);

async function runPlayground() {
    try {
        await init();
        console.log("PQCrypto WASM module initialized successfully.");
    } catch (e) {
        showAlert("Failed to load WebAssembly cryptographic module. Make sure pqcrypto-wasm is built.", 'error');
        console.error("WASM init error:", e);
        return;
    }

    // --- ML-KEM-768 ---
    document.getElementById('kem-keygen-btn').addEventListener('click', () => {
        hideAlert();
        try {
            const keypair = ml_kem_768_keygen();
            setVal('kem-pk-out', formatKey(keypair.public_key));
            setVal('kem-sk-out', formatKey(keypair.secret_key));
            ['kem-ct-out', 'kem-ss-encap', 'kem-ss-decap'].forEach((id) => setVal(id, ''));
        } catch (err) {
            showAlert(`Key Generation Error: ${err.message || err}`, 'error');
        }
    });

    document.getElementById('kem-encap-btn').addEventListener('click', () => {
        hideAlert();
        try {
            const pk = validateAndTrim(autofill('kem-pk-encap', 'kem-pk-out'), "Recipient Public Key (pk)", 1184);
            const result = ml_kem_768_encapsulate(pk);
            setVal('kem-ct-out', result.ciphertext);
            setVal('kem-ss-encap', result.shared_secret);
        } catch (err) {
            showAlert(`Encapsulation Error: ${err.message || err}`, 'error');
        }
    });

    document.getElementById('kem-decap-btn').addEventListener('click', () => {
        hideAlert();
        try {
            const sk = validateAndTrim(autofill('kem-sk-decap', 'kem-sk-out'), "Secret Key (sk)", 2400);
            const ct = validateAndTrim(autofill('kem-ct-decap', 'kem-ct-out'), "Ciphertext (ct)", 1088);
            setVal('kem-ss-decap', ml_kem_768_decapsulate(sk, ct));
        } catch (err) {
            showAlert(`Decapsulation Error: ${err.message || err}`, 'error');
        }
    });

    // --- ML-DSA-65 ---
    const dsaVerifyStatus = document.getElementById('dsa-verify-status');

    document.getElementById('dsa-keygen-btn').addEventListener('click', () => {
        hideAlert();
        try {
            const keypair = ml_dsa_65_keygen();
            setVal('dsa-pk-out', formatKey(keypair.public_key));
            setVal('dsa-sk-out', formatKey(keypair.secret_key));
            setVal('dsa-sig-out', '');
            dsaVerifyStatus.className = 'verify-status hidden';
        } catch (err) {
            showAlert(`Key Generation Error: ${err.message || err}`, 'error');
        }
    });

    document.getElementById('dsa-sign-btn').addEventListener('click', () => {
        hideAlert();
        try {
            const sk = validateAndTrim(autofill('dsa-sk-sign', 'dsa-sk-out'), "Secret Key (sk)", 2912);
            const msgBytes = new TextEncoder().encode(valOf('dsa-msg-sign'));
            setVal('dsa-sig-out', ml_dsa_65_sign(sk, msgBytes));
        } catch (err) {
            showAlert(`Signing Error: ${err.message || err}`, 'error');
        }
    });

    document.getElementById('dsa-verify-btn').addEventListener('click', () => {
        hideAlert();
        dsaVerifyStatus.className = 'verify-status hidden';
        try {
            const pk = validateAndTrim(autofill('dsa-pk-verify', 'dsa-pk-out'), "Public Key (pk)", 1952);
            const msgText = autofill('dsa-msg-verify', 'dsa-msg-sign');
            const sig = validateAndTrim(autofill('dsa-sig-verify', 'dsa-sig-out'), "Signature", 6704);
            setVerifyStatus(dsaVerifyStatus, ml_dsa_65_verify(pk, new TextEncoder().encode(msgText), sig));
        } catch (err) {
            showAlert(`Verification Error: ${err.message || err}`, 'error');
        }
    });

    // --- SLH-DSA-SHA2-128s ---
    const slhSignBtn = document.getElementById('slh-sign-btn');
    const slhVerifyBtn = document.getElementById('slh-verify-btn');
    const slhVerifyStatus = document.getElementById('slh-verify-status');

    document.getElementById('slh-keygen-btn').addEventListener('click', () => {
        hideAlert();
        try {
            const keypair = slh_dsa_128s_keygen();
            setVal('slh-pk-out', formatKey(keypair.public_key));
            setVal('slh-sk-out', formatKey(keypair.secret_key));
            setVal('slh-sig-out', '');
            slhVerifyStatus.className = 'verify-status hidden';
        } catch (err) {
            showAlert(`Key Generation Error: ${err.message || err}`, 'error');
        }
    });

    slhSignBtn.addEventListener('click', () => {
        hideAlert();
        withBusyButton(slhSignBtn, 'Computing Signature (please wait)...', () => {
            try {
                const sk = validateAndTrim(autofill('slh-sk-sign', 'slh-sk-out'), "Secret Key (sk)", 64);
                const msgBytes = new TextEncoder().encode(valOf('slh-msg-sign'));
                setVal('slh-sig-out', slh_dsa_128s_sign(sk, msgBytes));
            } catch (err) {
                showAlert(`Signing Error: ${err.message || err}`, 'error');
            }
        });
    });

    slhVerifyBtn.addEventListener('click', () => {
        hideAlert();
        slhVerifyStatus.className = 'verify-status hidden';
        withBusyButton(slhVerifyBtn, 'Verifying (please wait)...', () => {
            try {
                const pk = validateAndTrim(autofill('slh-pk-verify', 'slh-pk-out'), "Public Key (pk)", 32);
                const msgText = autofill('slh-msg-verify', 'slh-msg-sign');
                const sig = validateAndTrim(autofill('slh-sig-verify', 'slh-sig-out'), "Signature", 7836);
                setVerifyStatus(slhVerifyStatus, slh_dsa_128s_verify(pk, new TextEncoder().encode(msgText), sig));
            } catch (err) {
                showAlert(`Verification Error: ${err.message || err}`, 'error');
            }
        });
    });
}

// Run the application
runPlayground();
