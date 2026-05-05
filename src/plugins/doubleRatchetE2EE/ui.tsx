/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { Button } from "@components/Button";
import { Flex } from "@components/Flex";
import { Paragraph } from "@components/Paragraph";
import { ModalContent, ModalFooter, ModalHeader, ModalProps, ModalRoot, openModal } from "@utils/modal";
import { Forms, Menu, TextInput, useState } from "@webpack/common";

interface PassphraseModalProps {
    modalProps: ModalProps;
    title: string;
    onSubmit(passphrase: string): Promise<void>;
}

function PassphraseModal({ modalProps, title, onSubmit }: PassphraseModalProps) {
    const [passphrase, setPassphrase] = useState("");
    const [error, setError] = useState<string>();
    const [busy, setBusy] = useState(false);

    async function submit() {
        if (!passphrase || busy) return;
        setBusy(true);
        setError(undefined);
        try {
            await onSubmit(passphrase);
            modalProps.onClose();
        } catch (e) {
            setError(e instanceof Error ? e.message : "Failed to unlock encrypted chat");
        } finally {
            setBusy(false);
        }
    }

    return (
        <ModalRoot {...modalProps}>
            <ModalHeader>
                <Forms.FormTitle tag="h4">{title}</Forms.FormTitle>
            </ModalHeader>
            <ModalContent>
                <Flex flexDirection="column" gap={12}>
                    <Paragraph>Enter the shared passphrase for this direct message.</Paragraph>
                    <TextInput
                        type="password"
                        value={passphrase}
                        onChange={setPassphrase}
                        placeholder="Shared passphrase"
                        onKeyDown={e => {
                            if (e.key === "Enter") void submit();
                        }}
                    />
                    {error && <Paragraph style={{ color: "var(--text-danger)" }}>{error}</Paragraph>}
                </Flex>
            </ModalContent>
            <ModalFooter>
                <Flex>
                    <Button variant="secondary" onClick={modalProps.onClose}>Cancel</Button>
                    <Button disabled={!passphrase || busy} onClick={() => void submit()}>
                        {busy ? "Starting" : "Start"}
                    </Button>
                </Flex>
            </ModalFooter>
        </ModalRoot>
    );
}

export function openPassphraseModal(title: string, onSubmit: (passphrase: string) => Promise<void>) {
    openModal(modalProps => <PassphraseModal modalProps={modalProps} title={title} onSubmit={onSubmit} />);
}

export function makeEncryptedChatMenuItem(active: boolean, action: () => void) {
    return (
        <Menu.MenuItem
            id="vc-double-ratchet-e2ee"
            label={active ? "End Encrypted Chat" : "Start Encrypted Chat"}
            action={action}
        />
    );
}

export function EncryptedStatusBadge() {
    return (
        <span
            style={{
                display: "inline-flex",
                alignItems: "center",
                borderRadius: 4,
                padding: "0 4px",
                marginLeft: 4,
                fontSize: 10,
                fontWeight: 600,
                lineHeight: "16px",
                color: "var(--text-positive)",
                background: "var(--background-modifier-selected)"
            }}
        >
            E2EE
        </span>
    );
}
