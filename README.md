# PromptLeak Guard (Chrome Extension)

## What it does
PromptLeak Guard monitors typing on **all websites** and detects likely sensitive data leaks in real time, including:

- `input` and `textarea`
- `contentEditable` elements (important for ChatGPT-style editors)

When risk is detected, it shows a **floating bottom-right alert** with:

- Severity color (green/yellow/red)
- Risk score (0–100)
- Findings list (masked where appropriate)

## How it detects
The detection engine looks for:

1. API keys (example: `sk-...`)
2. Environment-variable style assignments (example: `SECRET_KEY=...`, `API_KEY: ...`)
3. Sensitive keywords (password, token, secret, confidential, etc.)
4. Long tokens (15+ characters)
5. Emails and phone numbers
6. Aadhaar-like Indian IDs (format: 4-4-4 digits)

## Risk scoring (0–100, capped)

- Secret key → `+60`
- Env variable → `+30`
- Long token → `+30`
- Email/phone → `+20`
- Aadhaar → `+20`
- Cap at `100`

## ChatGPT protection (bonus)
On ChatGPT pages, if risk is **> 80**:
- The Send button is disabled
- Enter-to-send is intercepted (Shift+Enter still attempts to allow multiline)

## Security notes
This extension:
- Uses `textContent` for UI rendering (no `innerHTML` with user input)
- Masks detected values before displaying them
- Avoids storing user input

## Installation (Load unpacked)
1. Open `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked**
4. Select the folder: `prompt-leak-guard-extension`

## Demo scenario
Type into ChatGPT (or any editable field):
`RECAPTCHA_SECRET_KEY=abcdef123456789xyz`

Expected:
- Immediate red alert
- Risk score close to `100`
- Findings include the detected secret/env-key pattern

