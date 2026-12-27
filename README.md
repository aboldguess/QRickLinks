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

6. **Visitor map (optional).** Countries work from the start. For towns and cities, follow the steps under "Towns and cities on the map".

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

## Move to a new domain

Codes hold the address they were made with, so codes already printed keep using the old domain. They work for as long as it still points at this server.

1. **Point the new domain** at the server, and leave the old one pointing there too. A proxy or tunnel needs both names.
2. **Change the public address.** With Docker, set `DOMAIN` in `.env` to the new domain and run `docker compose up -d` (`restart` does not read `.env` again). Otherwise use Admin, Settings, where it takes effect at once. If `.env` has `PUBLIC_URL`, change that instead and restart the app.
3. **Check Admin, Settings.** The old domain should be listed under "Earlier addresses that still work". The app adds it by itself, and Caddy keeps its HTTPS certificate going. If it is missing, add it.
4. **Test both.** Scan an old code and a new one.
5. **Update other services** if you use them: the webhook address in Stripe, the redirect address in Google, and the CNAME record of any customer domain.

People have to log in again at the new address. Keep paying for the old domain while its codes are in use.

## Towns and cities on the map

Results always show countries. With a free MaxMind account, plans that include it (Pro and Business to begin with) also get a list of towns and cities, dots on the world map and a close-up of the busiest country. Visitors are not asked for anything.

The same steps, with buttons and a test, are in **Admin, Visitor map**. It takes about ten minutes, once.

1. **Make a free account** on the [MaxMind GeoLite sign-up page](https://www.maxmind.com/en/geolite2/signup). No payment card is needed.
2. **Copy your account ID.** Log in and open [Account Information](https://www.maxmind.com/en/accounts/current/edit). It is the number near the top, not your email address.
3. **Make a license key.** Open [Manage License Keys](https://www.maxmind.com/en/accounts/current/license-key), press "Generate new license key", type any name and press "Confirm". Copy the key before you leave that page, because it is only shown once.
4. **Paste both** into Admin, Visitor map, and press "Save and test". You are told straight away if something is wrong.
5. **Wait for "It is working".** The database downloads by itself. Towns appear for new visits from then on. Older visits keep only their country.

To set it up without the admin panel, put `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` in `.env` and restart.

Good to know:

- **Upkeep:** the app looks for a new version twice a day and deletes the old one. If updates fail for so long that the copy is over 30 days old, it is deleted, as MaxMind's licence requires, and results go back to countries until an update works. Admin shows a warning well before that.
- **Privacy:** the lookup happens on your server. The visitor's IP address is not saved or sent to anyone. What is saved is the town's name and a point rounded to about 10 km. The privacy page and the questions on the pricing page change to say so when this is on.
- **Accuracy:** it is a good guess, not a fact. Phones on mobile data often appear in a big city some way off, and some visits cannot be placed at all.
- **Space:** allow about 100 MB of disk and 100 MB of extra memory. A Raspberry Pi 4 or 5 is fine. The file is in the `maxmind` folder inside your data folder.
- **Firewall:** allow HTTPS out to `download.maxmind.com` and to addresses ending in `r2.cloudflarestorage.com`.
- **No dots:** Admin, Visitor map shows the address the server sees for you and whether MaxMind knows its town. For many phones and some home broadband it only knows the country. Cloudflare in front of another proxy is handled for you.
- **Every visitor in one town, or in none:** a proxy on another machine may be hiding their addresses. Start the app with `--trust-proxy`, but only if everything reaches it through that proxy.
- **Licence:** the database comes under [MaxMind's licence](https://www.maxmind.com/en/geolite/eula). It must not be used to find a particular person or home, and MaxMind has to be credited where the data is shown. The app shows the credit for you, so leave it in. If you charge for plans, read MaxMind's page on [showing its data to customers](https://support.maxmind.com/hc/en-us/articles/4408936690075).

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
| Links in total | 5 | 100 | No limit |
| New links a month | 10 | 200 | 1,000 |
| Scan history | 30 days | 1 year | 2 years |
| Pages that hold several links | 1 | 10 | 50 |
| People who can log in | 1 | 1 | 10 |
| Own web addresses | 0 | 1 | 10 |
| Logo, any colour, expiry, passwords, alerts | | Yes | Yes |
| Different places by phone, country or date | | Yes | Yes |
| Link pages without the site's name | | Yes | Yes |
| Towns and cities, once [set up](#towns-and-cities-on-the-map) | | Yes | Yes |
| Bulk create and API | | | Yes |

Prices, limits and special offers are all editable in Admin, Plans and offers. Printed codes keep working when someone stops paying. If they have more links than their plan includes in total, the oldest ones up to that number stay fully editable. The rest still work and can be paused or deleted, but where they go cannot be changed. Accounts made before these limits came in keep their old number of links and length of history for as long as they stay on the same plan. Accounts moved from the old version have no limit in total while they stay on Free.

**The list of links** shows visits, scans, clicks, the last 30 days and the last visit for each link, and sorts by any of them. The small picture of the destination is the one its site offers for sharing, or its icon if it has none. The server fetches these itself, so no other service sees your customers' links. Opening a link from the list is not counted as a visit.

**Link pages** open a list of links instead of sending people straight on, and can also ring a number or start an email. Each press is counted, except on pages with a password, and for phone and email buttons in Firefox. A page counts as one of the links in the plan.

**Teams:** an account owner invites people by email on the Account page. Each logs in as themselves and either changes links or only looks at results. They never see payments, API keys or the owner's password, and only the owner can change web addresses. If the plan drops to fewer places, the newest people are locked out until there is room.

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

`GET`, `PATCH` and `DELETE` work on `/api/v1/links/:id`. Add `/stats?days=30`, `/code.svg` or `/code.png` for results and codes. On plans that have them, results include `cities`, with a `cities_credit` line to show wherever you show the towns.

To send some people elsewhere, add `rules`. The first that fits is used. `device` is `ios`, `android` or `computer`, `country` is a two-letter code, and `from` and `to` are dates:

```json
{"url": "https://example.com", "rules": [{"device": "ios", "url": "https://apps.apple.com/app/id1"}, {"country": "FR", "url": "https://example.com/fr"}]}
```

To make a page, send `page` instead of `url`: `{"page": {"title": "Corner Cafe", "text": "Open daily", "items": [{"label": "Menu", "url": "https://example.com/menu"}]}}`.

## Work on it

```sh
npm install
npm run dev         # restarts when a file changes
npm test
npm run typecheck
```

TypeScript on Node with [Hono](https://hono.dev), Node's built-in SQLite, and plain HTML, CSS and browser modules. `src/lib` holds the rules, `src/routes` the addresses, `src/views` the pages, and `public` what the browser loads. `public/qr-render.js` draws every QR code, in both the browser and the server, so the preview is what you download.

This product includes GeoLite Data created by MaxMind, available from <https://www.maxmind.com>. It is not part of this repository: each server downloads its own copy. `test/fixtures/GeoLite2-City-Test.mmdb` is MaxMind's small sample file for tests.

The maps are drawn from [Natural Earth](https://www.naturalearthdata.com), which is in the public domain. Without the MaxMind database, country lookups use the [geo-whois-asn-country](https://github.com/sapics/ip-location-db) database, offline. Fonts are Gabarito and Hanken Grotesk, under the Open Font License.
