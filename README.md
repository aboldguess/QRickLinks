# QRickLinks

Short links and QR codes you can change after they are printed, with scan results, plans and payments built in.

![Home page](docs/home.png)

## Start it

You need [Node.js](https://nodejs.org) 22.18 or newer. Nothing else: the database is a single file, and there is no build step.

| System | Command |
| --- | --- |
| Linux, Raspberry Pi 4 and 5, Mac | `./start.sh` |
| Windows 11 | `start.bat` |

The first run installs what it needs and prints a one-time link. Open it to create the owner account. There is no default password.

| Option | What it does |
| --- | --- |
| `--port 9000` or `-p 9000` | Port to use (default 8080). If it is busy, the next free one is taken. |
| `--public` | Accept visitors from anywhere. This is the default; forward the port on your router. |
| `--lan` | Only accept devices on your own network. |
| `--local` | Only accept this computer. |
| `--data folder` | Where the database lives (default `./data`). |
| `--trust-proxy` | Believe the visitor address sent by a proxy on another machine. |

The same options work with `npm start -- --port 9000`. They can also go in a `.env` file: copy `.env.example`.

## Go live

The Admin page lists what is still missing. The order that matters:

1. **Public address.** Set your real domain in Admin, Settings before you print anything. It is inside every code, and codes that are already printed cannot be changed to a new domain.
2. **HTTPS.** Payments, logins and phone cameras all expect it. See below.
3. **Email.** Fill in any SMTP account. Without it, password resets only appear on the console.
4. **Payments.** Paste your Stripe secret key and add the webhook shown on the settings page. Products and prices are created in Stripe for you. Until then, people who pick a paid plan join a waiting list. Try it with a Stripe test key first.
5. **Legal pages.** Add your business name and support email, then read `/terms` and `/privacy`. They are plain drafts, not legal advice.

Log in with Google is optional: add a client ID and secret in Settings.

### HTTPS with Docker

Point your domain at the server, open ports 80 and 443, then:

```sh
echo "DOMAIN=example.com" > .env
docker compose up -d --build
docker compose logs app      # shows the setup link
```

Caddy gets and renews certificates for your domain and for each customer domain that has been verified.

### HTTPS without Docker

Run a proxy on the same computer. With [Caddy](https://caddyserver.com), change `app:8080` to `localhost:8080` in `Caddyfile` and run `caddy run`. If you cannot open ports at home, a Cloudflare Tunnel to `http://localhost:8080` also works, though customers' own domains then need extra setup in Cloudflare.

Start the app with `--local` when a proxy on the same computer is in front, so nobody can go round it.

### Keep it running on a Raspberry Pi or Linux server

Save as `/etc/systemd/system/qricklinks.service`, with your own user and folder:

```ini
[Unit]
Description=QRickLinks
After=network-online.target
Wants=network-online.target

[Service]
User=pi
WorkingDirectory=/home/pi/QRickLinks
ExecStart=/home/pi/QRickLinks/start.sh --port 8080
Restart=always

[Install]
WantedBy=multi-user.target
```

Then `sudo systemctl enable --now qricklinks`. Read the setup link with `journalctl -u qricklinks`.

If a proxy or router points at a fixed port, make sure nothing else uses it: the app moves to the next port rather than failing.

## Move from the old version

Codes made with the old app keep working if the new site answers on the **same public address**.

```sh
npm run import-legacy -- path/to/instance/qricklinks.db --static path/to/old/static
```

Set the new site up first, then run this. It copies accounts, links, looks and visits, and is safe to run twice. It leaves out visitors' IP and MAC addresses. Any account still using the old built-in admin password loses that password.

## Plans

| | Free | Pro | Business |
| --- | --- | --- | --- |
| Price | £0 | £9 a month or £90 a year | £29 a month or £290 a year |
| New links a month | 10 | 200 | No limit |
| Scan history | 30 days | 2 years | 2 years |
| Own web addresses | 0 | 1 | 10 |
| Logo, any colour, expiry, passwords, alerts | | Yes | Yes |
| Bulk create and API | | | Yes |

Prices, limits and special offers are all editable in Admin, Plans and offers. Printed codes keep working when someone stops paying.

## Look after it

- **Back up:** Admin has "Download a backup of everything". To restore, stop the app and save the file as `data/qricklinks.db`.
- **Locked out:** `npm run admin -- you@example.com` makes that person an admin and prints a temporary password.
- **Update:** pull the new code and start it again. The database updates itself.
- **Abuse:** short links attract scammers. Reports from the "Report a link" page appear in Admin, Links and reports, where you can block a link. You can also ban destination websites in Settings.

## API

On plans that include it, make a key on the Account page and send it as `Authorization: Bearer <key>`.

```sh
curl https://example.com/api/v1/links -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"url":"https://example.com/menu","title":"Menu"}'
```

`GET`, `PATCH` and `DELETE` work on `/api/v1/links/:id`. Add `/stats?days=30`, `/code.svg` or `/code.png` for results and codes.

## Work on it

```sh
npm install
npm run dev         # restarts when a file changes
npm test
npm run typecheck
```

TypeScript on Node with [Hono](https://hono.dev), Node's built-in SQLite, and plain HTML, CSS and browser modules. `src/lib` holds the rules, `src/routes` the addresses, `src/views` the pages, and `public` what the browser loads. `public/qr-render.js` draws every QR code, in both the browser and the server, so the preview is what you download.

Country lookups use the [geo-whois-asn-country](https://github.com/sapics/ip-location-db) database, offline. Fonts are Gabarito and Hanken Grotesk, under the Open Font License.
