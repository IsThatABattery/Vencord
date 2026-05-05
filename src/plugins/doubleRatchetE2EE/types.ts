/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

export const FRAME_PREFIX = "VC-E2EE:v1:";
export const WIRE_VERSION = 1;
export const WIRE_ALGORITHM = "DR-P256-AESGCM-HKDFSHA256";

export interface RatchetHeader {
    dh: string;
    n: number;
    pn: number;
    ratchet: boolean;
}

export interface WireMessagePayload {
    v: typeof WIRE_VERSION;
    alg: typeof WIRE_ALGORITHM;
    header: RatchetHeader;
    nonce: string;
    ciphertext: string;
}

export interface ChainState {
    key: string;
    index: number;
}

export interface DhKeyPairState {
    publicKey: string;
    privateKey: string;
}

export interface SkippedMessageKey {
    id: string;
    key: string;
}

export interface PersistedSessionState {
    version: 1;
    channelId: string;
    selfId: string;
    peerId: string;
    rootKey: string;
    sendingChain: ChainState;
    receivingChain: ChainState;
    dhs: DhKeyPairState;
    dhr?: string;
    sendingRatchetRemotePublicKey?: string;
    previousSendingChainLength: number;
    skippedMessageKeys: SkippedMessageKey[];
}

export interface StoredSessionEnvelope {
    version: 1;
    salt: string;
    nonce: string;
    ciphertext: string;
}

export interface ActiveSession {
    state: PersistedSessionState;
    storageKey: CryptoKey;
    storageSalt: string;
}

export interface TripleRatchetIdentityProvider {
    readonly disabled: true;
    readonly reason: "ML-KEM Braid is not implemented";
}

export interface SparseContinuousKeyAgreement {
    readonly disabled: true;
    readonly reason: "SCKA is disabled until Triple Ratchet support is implemented";
}

export interface EncryptedMessageMetadata {
    originalCiphertext: string;
    decryptedAt: number;
    error?: string;
}
