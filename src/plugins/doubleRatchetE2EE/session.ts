/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import * as DataStore from "@api/DataStore";

import { aesGcmDecryptWithKey, aesGcmEncryptWithKey, base64UrlToBytes, bytesToBase64Url, bytesToUtf8, derivePassphraseAesKey, randomBytes, utf8ToBytes } from "./crypto";
import { createInitialRatchetState, ratchetDecrypt, ratchetEncrypt } from "./ratchet";
import { ActiveSession, PersistedSessionState, StoredSessionEnvelope, WireMessagePayload } from "./types";
import { encodeFrame } from "./wire";

const STORE_PREFIX = "doubleRatchetE2EE-session:";
const activeSessions = new Map<string, ActiveSession>();

function storeKey(channelId: string) {
    return `${STORE_PREFIX}${channelId}`;
}

async function encryptState(state: PersistedSessionState, storageKey: CryptoKey) {
    const encrypted = await aesGcmEncryptWithKey(storageKey, utf8ToBytes(JSON.stringify(state)));
    return {
        nonce: bytesToBase64Url(encrypted.nonce),
        ciphertext: bytesToBase64Url(encrypted.ciphertext)
    };
}

async function decryptState(envelope: StoredSessionEnvelope, storageKey: CryptoKey) {
    const plaintext = await aesGcmDecryptWithKey(storageKey, base64UrlToBytes(envelope.nonce), base64UrlToBytes(envelope.ciphertext));
    return JSON.parse(bytesToUtf8(plaintext)) as PersistedSessionState;
}

export function getActiveSession(channelId: string) {
    return activeSessions.get(channelId);
}

export function isSessionActive(channelId: string) {
    return activeSessions.has(channelId);
}

export function closeSession(channelId: string) {
    activeSessions.delete(channelId);
}

export async function startSession(channelId: string, selfId: string, peerId: string, passphrase: string) {
    const existing = await DataStore.get<StoredSessionEnvelope>(storeKey(channelId));
    const storageSalt = existing?.salt ?? bytesToBase64Url(randomBytes(16));
    const storageKey = await derivePassphraseAesKey(passphrase, base64UrlToBytes(storageSalt));
    const state = existing
        ? await decryptState(existing, storageKey)
        : await createInitialRatchetState(channelId, selfId, peerId, passphrase);

    if (state.selfId !== selfId || state.peerId !== peerId) {
        throw new Error("Stored session does not match this DM");
    }

    activeSessions.set(channelId, {
        state,
        storageKey,
        storageSalt
    });

    if (!existing) await persistSession(channelId);
    return state;
}

export async function persistSession(channelId: string) {
    const active = activeSessions.get(channelId);
    if (!active) return;

    const encrypted = await encryptState(active.state, active.storageKey);
    await DataStore.set(storeKey(channelId), {
        version: 1,
        salt: active.storageSalt,
        ...encrypted
    } satisfies StoredSessionEnvelope);
}

export async function encryptSessionMessage(channelId: string, plaintext: string) {
    const active = activeSessions.get(channelId);
    if (!active) throw new Error("No active encrypted session");

    const payload = await ratchetEncrypt(active.state, plaintext);
    await persistSession(channelId);
    return encodeFrame(payload);
}

export async function decryptSessionMessage(channelId: string, payload: WireMessagePayload) {
    const active = activeSessions.get(channelId);
    if (!active) throw new Error("No active encrypted session");

    const plaintext = await ratchetDecrypt(active.state, payload);
    await persistSession(channelId);
    return plaintext;
}

export const disabledTripleRatchet = {
    disabled: true,
    reason: "ML-KEM Braid is not implemented"
} as const;

export const disabledScka = {
    disabled: true,
    reason: "SCKA is disabled until Triple Ratchet support is implemented"
} as const;
