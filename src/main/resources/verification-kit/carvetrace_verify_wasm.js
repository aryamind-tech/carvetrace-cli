/* @ts-self-types="./carvetrace_verify_wasm.d.ts" */

/**
 * Read-only structural summary for the chain visualisation. Re-parses the
 * `.ctp` (cheap, the verifier already does this internally) and projects
 * the structural fields needed by the SVG into a flat JS object. This is
 * the data the new dynamic chain viz consumes; it does NOT invoke the
 * verifier. Verification status is the responsibility of [`verify_ctp`].
 *
 * Returns:
 * ```js
 * {
 *   "parse_ok": true | false,
 *   "total_events": <int>,
 *   "anchor_count": <int>,
 *   "spotlighted_index": <int>,        // index of spotlighted anchor; -1 if empty
 *   "from_hash":   "<12-char hex>",    // truncated prefix, "" if absent
 *   "to_hash":     "<12-char hex>",
 *   "anchors":     [ { "index": <int>, "hash": "<12-char hex>",
 *                       "is_spotlighted": <bool>, "is_anchor": <bool> } ]
 * }
 * ```
 *
 * The wasm-bindgen wrapper here is a one-line shim around
 * [`chain_summary_core`] — the pure-Rust core is the host-testable
 * implementation. **This is a structural projection, not a verifier
 * change.** The verifier (`crate::verifier::verify`) is untouched.
 * @param {Uint8Array} bytes
 * @returns {any}
 */
function chain_summary(bytes) {
    const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.chain_summary(ptr0, len0);
    return takeObject(ret);
}
exports.chain_summary = chain_summary;

/**
 * Entry point exposed to JavaScript. Accepts the raw `.ctp` (or legacy
 * CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — magic-byte input-type sniffer.
 *
 * Lets the JS dispatcher route a dropped file to the right verifier without
 * trusting the user-supplied filename. Tiny (~10 LOC), purely structural, no
 * crypto. Recognised types :
 *
 * - `"bundle_zip"` — ZIP local-file-header magic `PK\x03\x04`
 * - `"pdf"` — `%PDF-`
 * - `"json"` — leading `{` or `[` after optional whitespace
 * - `"ctp_envelope"` — existing CTP magic via `parse()` would parse OK ;
 *   surfaced separately so the JS doesn't need to attempt-and-rollback
 * - `"unknown"` — anything else
 *
 * The JS dispatcher uses this for primary routing ; per-format WASM verifiers
 * also do their own format check internally, so this is a guardrail, not a
 * security boundary.
 * @param {Uint8Array} data
 * @returns {string}
 */
function detect_input_type(data) {
    let deferred2_0;
    let deferred2_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        wasm.detect_input_type(retptr, ptr0, len0);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred2_0 = r0;
        deferred2_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export4(deferred2_0, deferred2_1, 1);
    }
}
exports.detect_input_type = detect_input_type;

/**
 * @param {Uint8Array} canonical_report_bytes
 * @param {Uint8Array} attestation_bytes
 * @param {string} public_key_pem
 * @returns {any}
 */
function verify_canonical_report(canonical_report_bytes, attestation_bytes, public_key_pem) {
    const ptr0 = passArray8ToWasm0(canonical_report_bytes, wasm.__wbindgen_export);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passArray8ToWasm0(attestation_bytes, wasm.__wbindgen_export);
    const len1 = WASM_VECTOR_LEN;
    const ptr2 = passStringToWasm0(public_key_pem, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len2 = WASM_VECTOR_LEN;
    const ret = wasm.verify_canonical_report(ptr0, len0, ptr1, len1, ptr2, len2);
    return takeObject(ret);
}
exports.verify_canonical_report = verify_canonical_report;

/**
 * CARVETRACE.FORGEABILITY Phase A.5 — per-event producer-signature authentication
 * for the bundle's `raw/events.proto`. Mirror of Java's
 * `ChainVerifier#verifyAuthenticated` (carvetrace-verify@a039489).
 *
 * Input :
 *   `events_proto_bytes`   the bytes of `raw/events.proto` extracted from the
 *                          bundle ZIP (length-prefixed envelope stream, same as
 *                          `verify_oversight_binding`)
 *   `public_key_pem`       the producer's public key in PEM-encoded ECDSA-P256
 *                          SubjectPublicKeyInfo form (the bundle ships this at
 *                          `verification/public-key.pem`)
 *
 * Returns :
 * ```js
 * {
 *   "result": "VERIFIED" | "FAILED",
 *   "events_authenticated": <int>,   // when VERIFIED
 *   "chain_index": <int>,            // when FAILED — zero-based
 *   "reason": "<human-readable>"     // when FAILED
 * }
 * ```
 *
 * Closes the WASM-side half of the integrity gap : pre-A.5 the browser
 * verifier-of-record reached "VERIFIED" without per-event signature validation,
 * trusting only the bundle envelope. The bundle envelope catches POST-bundling
 * tampering (because `bundle.sig` covers `manifest.json` which carries
 * `SHA-256(raw/events.proto)`), but PRE-bundling forged signatures slipped
 * through. This export closes that residual.
 * @param {Uint8Array} events_proto_bytes
 * @param {string} public_key_pem
 * @returns {any}
 */
function verify_chain_signatures(events_proto_bytes, public_key_pem) {
    const ptr0 = passArray8ToWasm0(events_proto_bytes, wasm.__wbindgen_export);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(public_key_pem, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len1 = WASM_VECTOR_LEN;
    const ret = wasm.verify_chain_signatures(ptr0, len0, ptr1, len1);
    return takeObject(ret);
}
exports.verify_chain_signatures = verify_chain_signatures;

/**
 * `.ctp`) bytes (typically supplied via `await file.arrayBuffer()` then
 * `new Uint8Array(buffer)`) and returns a structured object:
 *
 * ```js
 * {
 *   "result": "VERIFIED" | "FAILED" | "ERROR",
 *   "checks": { "signature": "PASS", ... },
 *   "subject": { "log", "producer_id", "event_count", "from_hlc", "to_hlc" },
 *   "events_verified": <int>,
 *   "warnings": [string],
 *   "failure": { "check", "reason", "attribution" }   // present only on failure
 * }
 * ```
 *
 * Network access is never invoked: the function is pure, runs entirely on
 * the bytes the page hands it. Verifiable in browser devtools by watching
 * the network tab during a verification.
 * @param {Uint8Array} bytes
 * @returns {any}
 */
function verify_ctp(bytes) {
    const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.verify_ctp(ptr0, len0);
    return takeObject(ret);
}
exports.verify_ctp = verify_ctp;

/**
 * CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — generic ECDSA-P256 signature
 * verification helper, exposed so the JS bundle dispatcher can verify the
 * bundle's `bundle.sig` (a DER-encoded ECDSA signature over the canonical
 * bytes of `manifest.json`) without re-implementing ECDSA in JS via Web
 * Crypto (which would risk byte-identity drift with the Java verifier).
 *
 * Returns `"OK"` on success, an error string otherwise. The JS surface
 * translates this to a verdict step entry. Uses the `p256` crate already
 * linked into the WASM bundle — adds no new dependency.
 * @param {Uint8Array} payload
 * @param {Uint8Array} der_signature
 * @param {string} public_key_pem
 * @returns {string}
 */
function verify_ecdsa_p256_der(payload, der_signature, public_key_pem) {
    let deferred4_0;
    let deferred4_1;
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passArray8ToWasm0(payload, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(der_signature, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(public_key_pem, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len2 = WASM_VECTOR_LEN;
        wasm.verify_ecdsa_p256_der(retptr, ptr0, len0, ptr1, len1, ptr2, len2);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        deferred4_0 = r0;
        deferred4_1 = r1;
        return getStringFromWasm0(r0, r1);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
        wasm.__wbindgen_export4(deferred4_0, deferred4_1, 1);
    }
}
exports.verify_ecdsa_p256_der = verify_ecdsa_p256_der;

/**
 * Article 14 first-class binding — entry point for the JS bundle dispatcher.
 *
 * Input : the bytes of `raw/events.proto` extracted from the v0.4 bundle ZIP
 * (length-prefixed envelope stream, see [`crate::oversight_binding`] module
 * doc for the wire layout). The dispatcher already verifies this file's
 * SHA-256 against `manifest.json`, so by the time we get here the bytes are
 * known-untampered ; this verifier asserts a SEMANTIC property over them
 * (every `HumanOversightEvent` provably binds to an `ai.inference` referent
 * on the same chain).
 *
 * Returns :
 * ```js
 * {
 *   "result": "VERIFIED" | "FAILED",
 *   "oversight_count": <int>,                // when VERIFIED
 *   "chain_index": <int>,                    // when FAILED — zero-based
 *   "reason": "<human-readable>"             // when FAILED
 * }
 * ```
 *
 * Pre-Article-14-first-class, the JS bundle CLI line 236-237 explicitly
 * noted "per-event chain signatures in raw/events.proto … the v0.4 verifier
 * doesn't iterate them" — oversight binding fell into the same gap. This
 * export closes that gap on the WASM side ; the parallel Java verifier
 * `com.carvetrace.verify.chain.OversightBindingVerifier` does the same on
 * the server side, and the cross-impl harness asserts byte-identity of the
 * verdict shape.
 * @param {Uint8Array} events_proto_bytes
 * @returns {any}
 */
function verify_oversight_binding(events_proto_bytes) {
    const ptr0 = passArray8ToWasm0(events_proto_bytes, wasm.__wbindgen_export);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.verify_oversight_binding(ptr0, len0);
    return takeObject(ret);
}
exports.verify_oversight_binding = verify_oversight_binding;

/**
 * @param {Uint8Array} bytes
 * @param {string} public_key_pem
 * @returns {any}
 */
function verify_v03_report(bytes, public_key_pem) {
    const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(public_key_pem, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len1 = WASM_VECTOR_LEN;
    const ret = wasm.verify_v03_report(ptr0, len0, ptr1, len1);
    return takeObject(ret);
}
exports.verify_v03_report = verify_v03_report;
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_debug_string_07cb72cfcc952e2b: function(arg0, arg1) {
            const ret = debugString(getObject(arg1));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_throw_9c75d47bf9e7731e: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg_new_2fad8ca02fd00684: function() {
            const ret = new Object();
            return addHeapObject(ret);
        },
        __wbg_new_with_length_95e51bab415f3ca8: function(arg0) {
            const ret = new Array(arg0 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_set_5337f8ac82364a3f: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = Reflect.set(getObject(arg0), getObject(arg1), getObject(arg2));
            return ret;
        }, arguments); },
        __wbg_set_f614f6a0608d1d1d: function(arg0, arg1, arg2) {
            getObject(arg0)[arg1 >>> 0] = takeObject(arg2);
        },
        __wbindgen_cast_0000000000000001: function(arg0) {
            // Cast intrinsic for `F64 -> Externref`.
            const ret = arg0;
            return addHeapObject(ret);
        },
        __wbindgen_cast_0000000000000002: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return addHeapObject(ret);
        },
        __wbindgen_object_drop_ref: function(arg0) {
            takeObject(arg0);
        },
    };
    return {
        __proto__: null,
        "./carvetrace_verify_wasm_bg.js": import0,
    };
}

function addHeapObject(obj) {
    if (heap_next === heap.length) heap.push(heap.length + 1);
    const idx = heap_next;
    heap_next = heap[idx];

    heap[idx] = obj;
    return idx;
}

function debugString(val) {
    // primitive types
    const type = typeof val;
    if (type == 'number' || type == 'boolean' || val == null) {
        return  `${val}`;
    }
    if (type == 'string') {
        return `"${val}"`;
    }
    if (type == 'symbol') {
        const description = val.description;
        if (description == null) {
            return 'Symbol';
        } else {
            return `Symbol(${description})`;
        }
    }
    if (type == 'function') {
        const name = val.name;
        if (typeof name == 'string' && name.length > 0) {
            return `Function(${name})`;
        } else {
            return 'Function';
        }
    }
    // objects
    if (Array.isArray(val)) {
        const length = val.length;
        let debug = '[';
        if (length > 0) {
            debug += debugString(val[0]);
        }
        for(let i = 1; i < length; i++) {
            debug += ', ' + debugString(val[i]);
        }
        debug += ']';
        return debug;
    }
    // Test for built-in
    const builtInMatches = /\[object ([^\]]+)\]/.exec(toString.call(val));
    let className;
    if (builtInMatches && builtInMatches.length > 1) {
        className = builtInMatches[1];
    } else {
        // Failed to match the standard '[object ClassName]'
        return toString.call(val);
    }
    if (className == 'Object') {
        // we're a user defined class or Object
        // JSON.stringify avoids problems with cycles, and is generally much
        // easier than looping through ownProperties of `val`.
        try {
            return 'Object(' + JSON.stringify(val) + ')';
        } catch (_) {
            return 'Object';
        }
    }
    // errors
    if (val instanceof Error) {
        return `${val.name}: ${val.message}\n${val.stack}`;
    }
    // TODO we could test for more things here, like `Set`s and `Map`s.
    return className;
}

function dropObject(idx) {
    if (idx < 1028) return;
    heap[idx] = heap_next;
    heap_next = idx;
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

function getStringFromWasm0(ptr, len) {
    return decodeText(ptr >>> 0, len);
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function getObject(idx) { return heap[idx]; }

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        wasm.__wbindgen_export3(addHeapObject(e));
    }
}

let heap = new Array(1024).fill(undefined);
heap.push(undefined, null, true, false);

let heap_next = heap.length;

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeObject(idx) {
    const ret = getObject(idx);
    dropObject(idx);
    return ret;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
cachedTextDecoder.decode();
function decodeText(ptr, len) {
    return cachedTextDecoder.decode(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

const wasmPath = `${__dirname}/carvetrace_verify_wasm_bg.wasm`;
const wasmBytes = require('fs').readFileSync(wasmPath);
const wasmModule = new WebAssembly.Module(wasmBytes);
let wasmInstance = new WebAssembly.Instance(wasmModule, __wbg_get_imports());
let wasm = wasmInstance.exports;
