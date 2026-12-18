# bantasy homepage design

The homepage is one static page at `bantasy.sminn.ee`. It tells a Traefik operator what bantasy does and how to install it. This document holds the copy and the look and feel.

The screenshots show a mockup of the page. It is a sketch for review, not the build.

![The hero of the mockup, dark theme](../site/design/hero-dark.png)

## Core message

**bantasy is a behaviour-based banning plugin for Traefik on Kubernetes.**

The reader runs Traefik on Kubernetes and sees scanner and bot traffic in the logs. The reader is technical and does not trust marketing copy.

The page has three parts:

1. **Features**: seven features in three groups. Catch, Escalate, Control.
2. **How to use it**: two steps. Install the Middleware, then use the CLI.
3. **Limits**: four things that bantasy does not do.

The README stays the reference. The page links to it and does not repeat it.

## Copy

### Header

- Wordmark: `bantasy` in Pirata One, with `ban` in red.
- Links: Features, Install, Reference (the README), GitHub.

### Hero

| Part | Copy |
|---|---|
| Headline | Don’t roll the dice. Block bad actors fast. |
| Paragraph | bantasy is a behaviour-based banning plugin for Traefik on Kubernetes. A client that probes for `/wp-login.php` is banned at the edge, and stays out longer each time it comes back. |
| Buttons | "Install" (to "How to use it") and "GitHub" |
| Image | The D20 with BAN on its top face |

### Catch: "Ban on what a client does."

Intro: A real user does not ask your site for `/.env`. bantasy bans the clients that do.

| Feature | Copy | Shown beside it |
|---|---|---|
| Ban an IP by the URLs it asks for | A trap rule matches the request path with a regular expression. The first match blocks the request and bans the client IP on every route. | The `repo:php-probe` trap rule, and the trap demo |
| Block suspicious user-agents | A rule matches part of the `User-Agent` or `Referer` header. It blocks the request, or it bans the IP as a trap rule does. | A `user-agent` rule for `BadBot` |
| Take bans from your other systems | Your sign-up service sees a suspicious email domain. It runs `bantasy add ip`, and the client IP is banned at the edge. Each rule names its source and its cause. | An `ip` ban with `source` and `cause` |

### Escalate: "Bans grow when the behaviour goes on."

Intro: One ban stops one probe. bantasy also answers the bot that comes back and the swarm that changes address.

| Feature | Copy | Shown beside it |
|---|---|---|
| Longer bans for persistent IPs | A banned IP that keeps probing stays banned: each probe moves the end of its ban. An IP that comes back after its ban gets a ban twice as long, up to 32 days. | A bar per strike: 8h, 16h, 32h, 64h, 5d, 11d, 21d, then the cap |
| Subnet bans that grow with the swarm | Three banned IPs in one /24 ban the whole /24. When the swarm is wider, the ban grows to a /22, a /20, then a /18. | A bar per prefix: /24 at 3 IPs, /22 at 6, /20 at 12, /18 at 24 |

### Control: "You decide. bantasy shows its work."

Intro: Every ban has a reason that you can read and an undo that you can run.

| Feature | Copy | Shown beside it |
|---|---|---|
| Ban and pardon from the command line | The `bantasy` CLI adds a ban, pardons an IP, lists each rule and looks up who holds an address. Each blocked request writes one JSON log line that names its rule or its cause. | `bantasy add ip`, `bantasy unban`, `bantasy ipinfo` |
| Built for Kubernetes, with nothing extra to run | bantasy is one Traefik plugin and two ConfigMaps. The ConfigMaps hold the rules, and the plugin picks up each change without a restart. | Struck out: daemon, database, sidecar, log parser. Kept: 1 Traefik plugin, 2 ConfigMaps |

### How to use it: "Two steps."

**1. Install bantasy as a Traefik middleware.** Add the plugin to the Traefik Helm values, mount the two ConfigMaps, and add the Middleware to your routes.

The step shows two YAML blocks from the README's "Kubernetes example": the Helm values and the Middleware. The version is `vX.Y.Z`.

**2. Use the CLI.** The CLI writes to the ConfigMaps with `kubectl`. Add your first trap rule, then list the rules.

```sh
go install github.com/sminnee/bantasy/cmd/bantasy@latest
bantasy add path '(?i)\.php($|\?)' --action ban-ip --reason "PHP scanner"
bantasy list
```

A last line links to the README: "The reference has every rule field, command and setting."

### Limits: "What bantasy does not do."

- It does not share trap bans between Traefik pods. Each pod keeps its own in memory, and a restart clears them.
- It does not limit request rates or inspect request bodies. It is not a web application firewall.
- It does not ban an IPv6 /64. A trap ban holds one exact address.
- It does not know who shares an IP. A subnet ban also blocks real users in that subnet, and an allow rule passes them.

### Footer

GitHub, Reference, Traefik Plugin Catalog, "MIT licence", the author.

### Voice

- Dry and exact. Short sentences, present tense, no superlatives and no exclamation marks.
- Each feature heading says what bantasy does. Each paragraph is at most three sentences.
- Headings and paragraphs use plain words: "subnet ban", "banned IP". The page also uses "trap rule", because the CLI and the logs use it.
- Every number on the page is a default from the README.
- No release number in any example: use `vX.Y.Z` and `@latest`.

`CONTEXT.md` avoids "subnet ban" in the docs, where the term is "range trap ban". The homepage is for a reader who has not read the glossary, so it uses the plain word. The README link gives the exact term.

## Look and feel

The name joins "ban" and "fantasy". The design takes one idea from this: **the D20**, the twenty-sided die of a role-playing game, with BAN on its top face. The type is that of an old rulebook: blackletter headings and a rough 17th-century book face. The layout stays a dark, exact, ops-style document. It has no dragons, no pixel art and no stock illustration.

![The whole mockup, dark theme](../site/design/homepage-dark.png)

![The whole mockup, light theme](../site/design/homepage-light.png)

### The D20

- The D20 is one SVG of ten flat faces in shades of red, seen face-on.
- The top face is solid red and holds `BAN` in the heading face.
- In the hero, it is the main image, about 400px wide, with a soft red glow.
- In the header and as the favicon, it is the same shape with no text.
- The Open Graph image is the D20 beside the headline.

### Colour

Dark is the default theme. A light theme follows `prefers-color-scheme`. Colour carries meaning: red is a block or a ban, green is an allow rule or a pardon. No other hue appears.

| Token | Dark | Light | Use |
|---|---|---|---|
| `--bg` | `#0f1115` | `#f6f3ec` | Page |
| `--surface` | `#171a21` | `#ffffff` | Code blocks, cards |
| `--line` | `#262a33` | `#ddd8cc` | Borders, rules |
| `--text` | `#e6e1d6` | `#1b1d22` | Body, headings |
| `--muted` | `#9a9ea8` | `#5c606a` | Secondary text |
| `--ban` | `#e85257` | `#c62a2f` | Accent, block, ban, the D20 |
| `--allow` | `#46a758` | `#2a7e3b` | Allow rule, pardon |

Text on each background must meet WCAG AA contrast, 4.5:1. `make site_check` checks each text token on `--bg` and `--surface`, and `--bg` on `--ban`, in both themes.

### Type

| Use | Font |
|---|---|
| Page and section headings, the wordmark, BAN on the D20 | Pirata One |
| Feature headings, header links, buttons | IM Fell English SC |
| Body | IM Fell English, 20px |
| Code only | JetBrains Mono |

- Each font is self-hosted as one WOFF2 file, Latin subset.
- The headline is 58px, so the blackletter stays readable. No blackletter text is smaller than 20px.
- No heading has an eyebrow line above it. The section heading stands alone.
- Body text in IM Fell English is at most three sentences per paragraph, as the copy has it. Long text stays in the README.

### The trap demo

The trap demo sits beside the first feature. It plays three steps in a loop: the request, the 403 with the trap line, then `bantasy unban`. Each of the first two steps shows for 1.5 s, and all three hold for 4 s. A Pause button stops the loop and shows all three steps (WCAG 2.2.2). It is the one piece of motion on the page. With `prefers-reduced-motion`, and with no script, it shows all three steps at once and has no button.

### Layout and behaviour

- One column, 1040px at most. The hero and each feature are two columns above 800px.
- Each feature has its copy on the left and its proof on the right.
- The page works with no JavaScript. The script only steps the trap demo and copies code.
- The page makes no request to another host: no analytics, no font CDN, no embeds.
- The page weighs under 250 KB with its four font files, before compression.

## Build

| Decision | Choice | Reason |
|---|---|---|
| Generator | Eleventy 3 | The author's other sites use it. |
| Place | `site/` in this repo | Copy and README change in one PR. |
| Output | `site/_site/` | Plain files that S3 can hold. |
| Go module | `site/` stays out of the module zip | Traefik downloads the module. The screenshots and the site files must not travel with the plugin. |
| CSS | One hand-written file with the tokens above | The page is small. No framework. |
| Checks | `make site_check`: `node:test` files in `site/test/` over the build, and the viewer-request tests in `site/edge/`. The site checks cover links, contrast, weight, other hosts and page structure. | Each rule above gets a check. CI runs it, and the deploy runs it before it publishes. |

### Publish

`.github/workflows/deploy.yml` publishes the site to `bantasy.sminn.ee` on each push to `main`, and on a manual run. It runs `make site_check`, so a failed check publishes nothing. Then it runs `site/deploy.sh` with the publish role. The script does these steps in this order, and stops at the first failure:

1. Sync `site/_site/` to the bucket, with `--delete`.
2. Update and publish the viewer-request function from `site/edge/viewer-request.js`.
3. Invalidate `/*` on the distribution.

The script refuses an empty build directory before step 1. The viewer-request function adds `index.html` to a directory URL. The link check resolves paths with the same function.

When a step after the sync fails, the bucket holds the new files and the old function stays live. Run the workflow again to recover.

The workflow reads its settings from the GitHub Environment `site`: `AWS_PUBLISH_ROLE_ARN`, `SITE_BUCKET`, `SITE_DISTRIBUTION_ID` and `SITE_VIEWER_REQUEST_FUNCTION`. `aws-infra` owns the bucket, the distribution, the function and the role, and gives these values.
