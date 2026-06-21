# PassForge — Password Generator

A clean, browser-based password generator I built to practice frontend development. No frameworks, no dependencies — just HTML, CSS, and vanilla JavaScript.

## Features

- Generate strong random passwords using `crypto.getRandomValues()` (more secure than Math.random)
- Control password length from 6 to 64 characters
- Choose character types: uppercase, lowercase, numbers, symbols
- Option to exclude ambiguous characters (0, O, 1, I, l)
- Generate up to 10 passwords at once
- Real-time entropy meter shows password strength in bits
- Strength bar with labels (Very Weak → Very Strong)
- History of last 20 passwords (saved in localStorage)
- Session stats: total generated, copied, average length and entropy
- One-click copy to clipboard
- Works on mobile too

## How to run

Just download the files and open `index.html` in any browser. No setup needed.

```
passforge/
├── index.html
├── style.css
└── script.js
```

## What I learned building this

- How entropy works in password security (H = L × log₂(N))
- Using the Web Crypto API for cryptographically secure randomness
- Fisher-Yates shuffle algorithm
- LocalStorage for data persistence
- CSS custom properties and range slider styling

## Tech used

- HTML5
- CSS3 (no frameworks)
- Vanilla JavaScript (ES6+)
- Google Fonts (Space Grotesk, JetBrains Mono)

## Future ideas

- Export history as CSV
- Passphrase generator (word-based)
- Dark mode toggle
- Password strength tips
