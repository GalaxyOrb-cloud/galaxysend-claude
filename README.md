# GalaxySend for Claude

<p align="center"><img src="media/how-it-works.gif" alt="A note is encrypted on your computer, GalaxySend stores only scrambled data, and your coworker's browser decrypts it with the key in the link" width="720"></p>

Let Claude send notes, secrets and files as **end-to-end encrypted, expiring links** from [GalaxySend](https://send.galaxyorb.cloud), and open links sent to you.

- Encrypted on your computer before upload, with the same code as the website. GalaxySend stores only encrypted data and never gets the key: it is in the link after `#`.
- Links open once (or until they expire), with an optional PIN.
- Secrets can go straight from a file (`.env`) into a link without passing through the chat.
- Free GalaxyOrb accounts send text notes. Files (up to 5 GB or 50 GB each) need Plus or Pro.

## Install (Claude Code)
Needs Node.js 20 or newer.

```
/plugin marketplace add GalaxyOrb-cloud/galaxysend-claude
/plugin install galaxysend@galaxyorb
```

Then ask Claude, e.g. "send me ~/videos/demo.mp4 with GalaxySend". The first time, Claude gives you a sign-in link. Your browser shows a code; paste it into the chat. The sign-in lasts 30 days. You can disconnect it at https://send.galaxyorb.cloud/my.

## What Claude can do
| Tool | What it does |
|---|---|
| `send` | Note text, a file's contents, one value from an env file, and/or one file → link |
| `open_note` | Open a link someone sent you; with `save_to`, straight to disk (never overwrites; can add a line to `.env`) |
| `list_notes`, `delete_note` | See whether your links were opened; delete one |
| `status` | Your membership and limits |
| `sign_in`, `finish_sign_in`, `sign_out` | Connect and disconnect this computer |

## Guides
- [How to send a file from Claude Code with a secure link](https://galaxyorb.cloud/guides/send-files-from-claude-code)
- [How to share an API key from Claude Code without it showing in the chat](https://galaxyorb.cloud/guides/share-api-key-from-claude-code)
- [How to give Claude Code a password, API key or secret file without pasting it](https://galaxyorb.cloud/guides/give-claude-code-a-secret)
- [How to use API keys with Claude Code without exposing them](https://galaxyorb.cloud/guides/keep-api-keys-secret-from-claude-code)

## Good to know
- Text you type into the chat has been seen by the AI service you use. To keep a secret out of it, ask Claude to send it from a file (`env_key` / `text_file`).
- The link itself appears in the chat. Use read-once links (the default) and a PIN for sensitive things.
- The plugin can read any file your user account can read, so only ask it to send what you mean to send.
- The sign-in token is saved in `~/.config/galaxysend/token.json`, readable only by you.

Terms: https://galaxyorb.cloud/terms#galaxysend · Privacy: https://galaxyorb.cloud/privacy#galaxysend

---
Copyright © 2026 GalaxyOrb LLC. All rights reserved. You may install and use this plugin with GalaxySend; no licence is granted to copy, modify or redistribute the code.
