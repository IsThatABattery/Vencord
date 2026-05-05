# doubleRatchetE2EE

Proof-of-concept one-on-one DM encryption for Vencord using a per-DM passphrase and a classic Double Ratchet scaffold.

This plugin has not been audited. Do not rely on it for high-risk, sensitive, or production security. It is intended to be updated as the implementation matures. AI was used solely to assist with writing code.

## Usage

Enable the plugin, open a one-on-one DM, use the attach/plus menu to start encrypted chat, enter the shared passphrase on both clients, then send messages normally.

Guild channels, group DMs, attachments, encrypted edits, and Triple Ratchet post-quantum behavior are not included in v1.
