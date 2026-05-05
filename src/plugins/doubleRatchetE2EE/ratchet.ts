/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { aesGcmDecrypt, aesGcmEncrypt, base64UrlToBytes, bytesToBase64Url, bytesToUtf8, concatBytes, deriveDhSecret, derivePassphraseBits, generateDhKeyPair, hkdf, hmacSha256, utf8ToBytes } from "./crypto";
import { PersistedSessionState, RatchetHeader, WIRE_ALGORITHM, WIRE_VERSION, WireMessagePayload } from "./types";

const MAX_SKIP = 100;

async function kdfChain(chainKey: string) {
    const key = base64UrlToBytes(chainKey);
    const nextChainKey = await hmacSha256(key, new Uint8Array([1]));
    const messageKey = await hmacSha256(key, new Uint8Array([2]));
    return {
        nextChainKey: bytesToBase64Url(nextChainKey),
        messageKey
    };
}

async function kdfRoot(rootKey: string, dhSecret: Uint8Array) {
    const material = await hkdf(concatBytes(base64UrlToBytes(rootKey), dhSecret), "VC-E2EE:v1:root-ratchet", 64);
    return {
        rootKey: bytesToBase64Url(material.slice(0, 32)),
        chainKey: bytesToBase64Url(material.slice(32))
    };
}

function headerAad(header: RatchetHeader) {
    return utf8ToBytes(JSON.stringify(header));
}

function skippedKeyId(dh: string, n: number) {
    return `${dh}:${n}`;
}

async function skipMessageKeys(state: PersistedSessionState, until: number) {
    if (until < state.receivingChain.index) return;
    if (until - state.receivingChain.index > MAX_SKIP) throw new Error("Too many skipped message keys");

    while (state.receivingChain.index < until) {
        const { nextChainKey, messageKey } = await kdfChain(state.receivingChain.key);
        state.skippedMessageKeys.push({
            id: skippedKeyId(state.dhr ?? "", state.receivingChain.index),
            key: bytesToBase64Url(messageKey)
        });
        state.receivingChain.key = nextChainKey;
        state.receivingChain.index++;
    }
    state.skippedMessageKeys = state.skippedMessageKeys.slice(-MAX_SKIP);
}

async function rotateSendingRatchet(state: PersistedSessionState) {
    if (!state.dhr || state.sendingRatchetRemotePublicKey === state.dhr) return;

    state.previousSendingChainLength = state.sendingChain.index;
    state.dhs = await generateDhKeyPair();
    const dhSecret = await deriveDhSecret(state.dhs.privateKey, state.dhr);
    const next = await kdfRoot(state.rootKey, dhSecret);
    state.rootKey = next.rootKey;
    state.sendingChain = {
        key: next.chainKey,
        index: 0
    };
    state.sendingRatchetRemotePublicKey = state.dhr;
}

async function rotateReceivingRatchet(state: PersistedSessionState, remotePublicKey: string) {
    await skipMessageKeys(state, state.previousSendingChainLength);
    state.previousSendingChainLength = state.sendingChain.index;
    state.dhr = remotePublicKey;

    const receiveSecret = await deriveDhSecret(state.dhs.privateKey, remotePublicKey);
    const receive = await kdfRoot(state.rootKey, receiveSecret);
    state.rootKey = receive.rootKey;
    state.receivingChain = {
        key: receive.chainKey,
        index: 0
    };

    state.dhs = await generateDhKeyPair();
    const sendSecret = await deriveDhSecret(state.dhs.privateKey, remotePublicKey);
    const send = await kdfRoot(state.rootKey, sendSecret);
    state.rootKey = send.rootKey;
    state.sendingChain = {
        key: send.chainKey,
        index: 0
    };
    state.sendingRatchetRemotePublicKey = remotePublicKey;
}

export async function createInitialRatchetState(channelId: string, selfId: string, peerId: string, passphrase: string): Promise<PersistedSessionState> {
    const [lowId, highId] = [selfId, peerId].sort();
    const bootstrap = await derivePassphraseBits(passphrase, utf8ToBytes(`VC-E2EE:v1:bootstrap:${channelId}:${lowId}:${highId}`));
    const rootKey = await hkdf(bootstrap, "VC-E2EE:v1:initial-root", 32);
    const lowToHigh = await hkdf(bootstrap, "VC-E2EE:v1:chain:low-to-high", 32);
    const highToLow = await hkdf(bootstrap, "VC-E2EE:v1:chain:high-to-low", 32);
    const selfIsLow = selfId === lowId;

    return {
        version: 1,
        channelId,
        selfId,
        peerId,
        rootKey: bytesToBase64Url(rootKey),
        sendingChain: {
            key: bytesToBase64Url(selfIsLow ? lowToHigh : highToLow),
            index: 0
        },
        receivingChain: {
            key: bytesToBase64Url(selfIsLow ? highToLow : lowToHigh),
            index: 0
        },
        dhs: await generateDhKeyPair(),
        previousSendingChainLength: 0,
        skippedMessageKeys: []
    };
}

export async function ratchetEncrypt(state: PersistedSessionState, plaintext: string): Promise<WireMessagePayload> {
    await rotateSendingRatchet(state);
    const { nextChainKey, messageKey } = await kdfChain(state.sendingChain.key);
    const header = {
        dh: state.dhs.publicKey,
        n: state.sendingChain.index,
        pn: state.previousSendingChainLength,
        ratchet: state.sendingRatchetRemotePublicKey === state.dhr && state.dhr != null
    };
    const encrypted = await aesGcmEncrypt(messageKey, utf8ToBytes(plaintext), headerAad(header));

    state.sendingChain.key = nextChainKey;
    state.sendingChain.index++;

    return {
        v: WIRE_VERSION,
        alg: WIRE_ALGORITHM,
        header,
        nonce: bytesToBase64Url(encrypted.nonce),
        ciphertext: bytesToBase64Url(encrypted.ciphertext)
    };
}

export async function ratchetDecrypt(state: PersistedSessionState, payload: WireMessagePayload) {
    const backup = structuredClone(state);
    const skippedId = skippedKeyId(payload.header.dh, payload.header.n);
    const skippedIndex = state.skippedMessageKeys.findIndex(key => key.id === skippedId);

    try {
        if (skippedIndex >= 0) {
            const [skipped] = state.skippedMessageKeys.splice(skippedIndex, 1);
            const plaintext = await aesGcmDecrypt(base64UrlToBytes(skipped.key), base64UrlToBytes(payload.nonce), base64UrlToBytes(payload.ciphertext), headerAad(payload.header));
            return bytesToUtf8(plaintext);
        }

        if (payload.header.ratchet && payload.header.dh !== state.dhr) {
            await rotateReceivingRatchet(state, payload.header.dh);
        } else if (!payload.header.ratchet && payload.header.dh !== state.dhr) {
            state.dhr = payload.header.dh;
        }

        await skipMessageKeys(state, payload.header.n);

        const { nextChainKey, messageKey } = await kdfChain(state.receivingChain.key);
        const plaintext = await aesGcmDecrypt(messageKey, base64UrlToBytes(payload.nonce), base64UrlToBytes(payload.ciphertext), headerAad(payload.header));
        state.receivingChain.key = nextChainKey;
        state.receivingChain.index++;
        return bytesToUtf8(plaintext);
    } catch (e) {
        Object.assign(state, backup);
        throw e;
    }
}
