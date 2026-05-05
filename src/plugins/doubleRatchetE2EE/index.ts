/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { updateMessage } from "@api/MessageUpdater";
import { Devs } from "@utils/constants";
import definePlugin from "@utils/types";
import { Message } from "@vencord/discord-types";
import { ChannelStore, showToast, Toasts, UserStore } from "@webpack/common";

import { closeSession, decryptSessionMessage, encryptSessionMessage, isSessionActive, startSession } from "./session";
import { EncryptedMessageMetadata } from "./types";
import { EncryptedStatusBadge, makeEncryptedChatMenuItem, openPassphraseModal } from "./ui";
import { isFrame, parseFrame } from "./wire";

const pendingOwnPlaintext = new Map<string, string>();

function isOneOnOneDm(channel: any) {
    return channel?.isDM?.() === true && channel?.isGroupDM?.() !== true && channel?.isMultiUserDM?.() !== true;
}

function getPeerId(channel: any) {
    return channel?.recipients?.[0] ?? channel?.rawRecipients?.[0]?.id;
}

function markMessage(message: Message, content: string, originalCiphertext: string, error?: string) {
    updateMessage(message.channel_id, message.id, {
        content,
        vcDoubleRatchetE2EE: {
            originalCiphertext,
            decryptedAt: Date.now(),
            error
        } satisfies EncryptedMessageMetadata
    });
}

async function handleEncryptedMessage(message: Message) {
    if (!message?.content) return;

    let payload;
    try {
        payload = parseFrame(message.content);
    } catch {
        return;
    }
    if (!payload) return;

    const currentUserId = UserStore.getCurrentUser()?.id;
    if (message.author?.id === currentUserId) {
        const plaintext = pendingOwnPlaintext.get(message.content);
        if (!plaintext) return;

        pendingOwnPlaintext.delete(message.content);
        markMessage(message, plaintext, message.content);
        return;
    }

    if (!isSessionActive(message.channel_id)) return;

    try {
        const plaintext = await decryptSessionMessage(message.channel_id, payload);
        markMessage(message, plaintext, message.content);
    } catch {
        markMessage(message, "Encrypted message failed to decrypt", message.content, "decrypt-failed");
    }
}

function openStartModal(channel: any) {
    const selfId = UserStore.getCurrentUser()?.id;
    const peerId = getPeerId(channel);
    if (!selfId || !peerId) return;

    openPassphraseModal("Start Encrypted Chat", async passphrase => {
        await startSession(channel.id, selfId, peerId, passphrase);
        showToast("Encrypted chat started", Toasts.Type.SUCCESS);
    });
}

function ctxMenuPatch(children: any[], props: any) {
    const { channel } = props;
    if (!isOneOnOneDm(channel)) return;

    const active = isSessionActive(channel.id);
    children.push(makeEncryptedChatMenuItem(active, () => {
        if (active) {
            closeSession(channel.id);
            showToast("Encrypted chat ended", Toasts.Type.MESSAGE);
        } else {
            openStartModal(channel);
        }
    }));
}

export default definePlugin({
    name: "doubleRatchetE2EE",
    description: "Implementing the Signal Double Ratchet Algorithm for Discord",
    authors: [Devs.IsThatABattery],
    dependencies: ["MessageEventsAPI", "MessageUpdaterAPI", "MessageDecorationsAPI"],

    contextMenus: {
        "channel-attach": ctxMenuPatch
    },

    async onBeforeMessageSend(channelId, messageObj, options) {
        const channel = options.channel ?? ChannelStore.getChannel(channelId);
        if (!isOneOnOneDm(channel) || !isSessionActive(channelId)) return;
        if (!messageObj.content || isFrame(messageObj.content) || options.uploads?.length) return;

        const plaintext = messageObj.content;
        const frame = await encryptSessionMessage(channelId, plaintext);
        pendingOwnPlaintext.set(frame, plaintext);
        messageObj.content = frame;
        options.content = frame;
    },

    flux: {
        MESSAGE_CREATE({ message, optimistic }: { message: Message; optimistic?: boolean; }) {
            if (optimistic) return;
            void handleEncryptedMessage(message);
        },
        MESSAGE_UPDATE({ message }: { message: Message; }) {
            void handleEncryptedMessage(message);
        }
    },

    renderMessageDecoration({ message }) {
        return (message as any)?.vcDoubleRatchetE2EE ? EncryptedStatusBadge() : null;
    }
});
