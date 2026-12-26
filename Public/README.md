# Card Summoners

    server.js          backend: accounts, reset codes, profile, daily coins
    package.json       dependencies
    cards.json         starter cards every new player gets
    public/index.html  sign up, login, reset, home and profile pages
    .gitignore         keeps users.json and secrets out of Git

`users.json` is created automatically on the first sign up.

## Run
1. Install Node.js.
2. In this folder: `npm install`, then `npm start`.
3. Open http://localhost:3000

## Email (optional)
Set SMTP_HOST, SMTP_USER, SMTP_PASS (port 465). Without them, reset codes print in the terminal.
