/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

const te = new TextEncoder();
const td = new TextDecoder();
const PBKDF2_ITERATIONS = 210000;

function bufferSource(bytes: Uint8Array) {
    return bytes as unknown as BufferSource;
}

export function utf8ToBytes(value: string) {
    return te.encode(value);
}

export function bytesToUtf8(value: Uint8Array) {
    return td.decode(value);
}

export function randomBytes(length: number) {
    return crypto.getRandomValues(new Uint8Array(length));
}

export function bytesToBase64Url(bytes: Uint8Array) {
    let value = "";
    for (const byte of bytes) value += String.fromCharCode(byte);
    return btoa(value).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function base64UrlToBytes(value: string) {
    const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

export function concatBytes(...chunks: Uint8Array[]) {
    const out = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

export async function sha256(data: Uint8Array) {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", bufferSource(data)));
}

export async function derivePassphraseBits(passphrase: string, salt: Uint8Array, lengthBits = 256) {
    const key = await crypto.subtle.importKey("raw", bufferSource(utf8ToBytes(passphrase)), "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits({
        name: "PBKDF2",
        hash: "SHA-256",
        salt: bufferSource(salt),
        iterations: PBKDF2_ITERATIONS
    }, key, lengthBits));
}

export async function derivePassphraseAesKey(passphrase: string, salt: Uint8Array) {
    const bits = await derivePassphraseBits(passphrase, salt);
    return crypto.subtle.importKey("raw", bufferSource(bits), "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function hkdf(input: Uint8Array, info: string, lengthBytes: number, salt = new Uint8Array(32)) {
    const key = await crypto.subtle.importKey("raw", bufferSource(input), "HKDF", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits({
        name: "HKDF",
        hash: "SHA-256",
        salt: bufferSource(salt),
        info: bufferSource(utf8ToBytes(info))
    }, key, lengthBytes * 8));
}

export async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array) {
    const key = await crypto.subtle.importKey("raw", bufferSource(keyBytes), {
        name: "HMAC",
        hash: "SHA-256"
    }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, bufferSource(data)));
}

export async function aesGcmEncrypt(keyBytes: Uint8Array, plaintext: Uint8Array, additionalData?: Uint8Array) {
    const key = await crypto.subtle.importKey("raw", bufferSource(keyBytes), "AES-GCM", false, ["encrypt"]);
    const nonce = randomBytes(12);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({
        name: "AES-GCM",
        iv: bufferSource(nonce),
        additionalData: additionalData ? bufferSource(additionalData) : undefined
    }, key, bufferSource(plaintext)));
    return { nonce, ciphertext };
}

export async function aesGcmDecrypt(keyBytes: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, additionalData?: Uint8Array) {
    const key = await crypto.subtle.importKey("raw", bufferSource(keyBytes), "AES-GCM", false, ["decrypt"]);
    return new Uint8Array(await crypto.subtle.decrypt({
        name: "AES-GCM",
        iv: bufferSource(nonce),
        additionalData: additionalData ? bufferSource(additionalData) : undefined
    }, key, bufferSource(ciphertext)));
}

export async function aesGcmEncryptWithKey(key: CryptoKey, plaintext: Uint8Array) {
    const nonce = randomBytes(12);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({
        name: "AES-GCM",
        iv: bufferSource(nonce)
    }, key, bufferSource(plaintext)));
    return { nonce, ciphertext };
}

export async function aesGcmDecryptWithKey(key: CryptoKey, nonce: Uint8Array, ciphertext: Uint8Array) {
    return new Uint8Array(await crypto.subtle.decrypt({
        name: "AES-GCM",
        iv: bufferSource(nonce)
    }, key, bufferSource(ciphertext)));
}

export async function generateDhKeyPair() {
    const pair = await crypto.subtle.generateKey({
        name: "ECDH",
        namedCurve: "P-256"
    }, true, ["deriveBits"]) as CryptoKeyPair;
    const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const privateKey = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    return {
        publicKey: bytesToBase64Url(publicKey),
        privateKey: bytesToBase64Url(privateKey)
    };
}

export async function deriveDhSecret(privateKeyValue: string, publicKeyValue: string) {
    const privateKey = await crypto.subtle.importKey("pkcs8", bufferSource(base64UrlToBytes(privateKeyValue)), {
        name: "ECDH",
        namedCurve: "P-256"
    }, false, ["deriveBits"]);
    const publicKey = await crypto.subtle.importKey("raw", bufferSource(base64UrlToBytes(publicKeyValue)), {
        name: "ECDH",
        namedCurve: "P-256"
    }, false, []);
    return new Uint8Array(await crypto.subtle.deriveBits({
        name: "ECDH",
        public: publicKey
    }, privateKey, 256));
}
