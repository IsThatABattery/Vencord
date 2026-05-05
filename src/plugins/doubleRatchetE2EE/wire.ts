/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { base64UrlToBytes, bytesToBase64Url, bytesToUtf8, utf8ToBytes } from "./crypto";
import { FRAME_PREFIX, WIRE_ALGORITHM, WIRE_VERSION, WireMessagePayload } from "./types";

export class WireFrameError extends Error { }

export function encodeFrame(payload: WireMessagePayload) {
    return `${FRAME_PREFIX}${bytesToBase64Url(utf8ToBytes(JSON.stringify(payload)))}`;
}

export function parseFrame(content: string) {
    const trimmed = content.trim();
    if (!trimmed.startsWith("VC-E2EE:")) return null;
    if (!trimmed.startsWith(FRAME_PREFIX)) throw new WireFrameError("Unsupported encrypted message version");

    const payload = JSON.parse(bytesToUtf8(base64UrlToBytes(trimmed.slice(FRAME_PREFIX.length)))) as WireMessagePayload;
    if (payload.v !== WIRE_VERSION || payload.alg !== WIRE_ALGORITHM) {
        throw new WireFrameError("Unsupported encrypted message payload");
    }
    if (!payload.header?.dh || typeof payload.header.n !== "number" || typeof payload.header.pn !== "number") {
        throw new WireFrameError("Malformed encrypted message header");
    }
    if (!payload.nonce || !payload.ciphertext) throw new WireFrameError("Malformed encrypted message body");
    return payload;
}

export function isFrame(content: string) {
    return content.trim().startsWith(FRAME_PREFIX);
}
