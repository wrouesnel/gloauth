// Signs in to gloauth's OpenID Connect provider with real browsers (Chromium and
// Firefox, by Playwright), which send what Go's test client doesn't: Origin and
// Sec-Fetch-* headers, SameSite cookie handling, and page scripts run under the
// Content-Security-Policy. Run by `go run mage.go browserTest`, with the binary to
// test in GLOAUTH_BINARY.
//
// The provider serves auth.gloauth.localhost. app.gloauth.localhost is an
// application on the same site, app.other.localhost one on another site (a further
// trusted domain). Browsers resolve every *.localhost name to this host.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { chromium, firefox } from 'playwright';

const binary = process.env.GLOAUTH_BINARY;
if (!binary) {
  console.error('GLOAUTH_BINARY must name the gloauth binary to test');
  process.exit(2);
}

const password = 'correct horse battery staple';
const verifier = crypto.randomBytes(32).toString('base64url');
const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

const [oidcPort, ldapPort, appPort] = [await freePort(), await freePort(), await freePort()];
const ISS = `http://auth.gloauth.localhost:${oidcPort}`;
const sameSite = 'app.gloauth.localhost';
const crossSite = 'app.other.localhost';
// Applications' callbacks: nothing serves them, the tests only see the browser go there.
const callback = (app) => `https://${app}/cb`;

// gloauth, with one user, alice, in group staff, which may use the admin page.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gloauth-browser-'));
const hash = crypto.createHash('sha256').update(password).digest('hex');
fs.writeFileSync(path.join(dir, 'gloauth.cfg'), `
[ldap]
  enabled = true
  listen = "127.0.0.1:${ldapPort}"
[ldaps]
  enabled = false
[oidc]
  enabled = true
  domain = "gloauth.localhost"
  issuer = "${ISS}"
  listen = ":${oidcPort}"
  stateDir = "${path.join(dir, 'state')}"
  trustedDomains = ["other.localhost"]
  adminGroups = ["staff"]
[backend]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[groups]]
  name = "staff"
  gidnumber = 5501
[[users]]
  name = "alice"
  givenname = "Alice"
  mail = "alice@gloauth.localhost"
  uidnumber = 5001
  primarygroup = 5501
  passsha256 = "${hash}"
`);
fs.mkdirSync(path.join(dir, 'state'));
const gloauth = spawn(binary, ['-c', path.join(dir, 'gloauth.cfg')], { stdio: ['ignore', 'pipe', 'pipe'] });
let gloauthLog = '';
gloauth.stdout.on('data', (d) => { gloauthLog += d; });
gloauth.stderr.on('data', (d) => { gloauthLog += d; });

// The applications' pages: a link to sign in, and a form that signs out by POST.
const app = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  res.setHeader('Content-Type', 'text/html');
  if (u.pathname === '/start') {
    res.end(`<!doctype html><title>app</title><a id="go" href="${escape(u.searchParams.get('to'))}">Sign in</a>`);
  } else if (u.pathname === '/signout') {
    const hidden = [...u.searchParams].map(([k, v]) => `<input type="hidden" name="${escape(k)}" value="${escape(v)}">`).join('');
    res.end(`<!doctype html><title>app</title><form method="post" action="${ISS}/end_session">${hidden}<button id="go">Sign out</button></form>`);
  } else {
    res.statusCode = 404;
    res.end('not found');
  }
});
const escape = (s) => String(s).replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
await new Promise((resolve) => app.listen(appPort, resolve));
const appPage = (host, p, params) => `http://${host}:${appPort}${p}?${new URLSearchParams(params)}`;

function authorize(clientID, extra = {}) {
  return `${ISS}/authorize?${new URLSearchParams({
    client_id: clientID, redirect_uri: callback(clientID), response_type: 'code',
    scope: 'openid profile email groups', state: crypto.randomBytes(8).toString('hex'), nonce: 'n',
    code_challenge: challenge, code_challenge_method: 'S256', ...extra,
  })}`;
}

const results = [];
function check(name, pass, info = '') {
  results.push({ name, pass });
  console.log(`${pass ? 'ok  ' : 'FAIL'} ${name}${pass || !info ? '' : `: ${info}`}`);
}

async function waitForProvider() {
  for (let i = 0; i < 100; i++) {
    try {
      const sock = await new Promise((resolve, reject) => {
        const s = net.connect(oidcPort, '127.0.0.1', () => resolve(s));
        s.on('error', reject);
      });
      sock.end();
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  throw new Error(`gloauth didn't start:\n${gloauthLog}`);
}

// A browser, with what it sent to applications' callbacks and any CSP violations.
async function newBrowser(browserType) {
  const browser = await browserType.launch();
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const seen = { callbacks: [], csp: [] };
  ctx.on('request', (r) => {
    if (r.url().startsWith('https://app.')) seen.callbacks.push({ method: r.method(), url: r.url(), body: r.postData() || '' });
  });
  ctx.on('page', (p) => p.on('console', (m) => {
    if (/Content.Security.Policy/i.test(m.text())) seen.csp.push(m.text());
  }));
  return { browser, ctx, seen };
}

async function goto(page, url) {
  try { await page.goto(url); } catch { /* an application's callback, which nothing serves */ }
}

// Waits for the browser to reach an application's callback, and returns its code.
async function codeAt(seen, app, from) {
  for (let i = 0; i < 50; i++) {
    const hit = seen.callbacks.slice(from).find((c) => c.url.startsWith(callback(app)));
    if (hit) return new URL(hit.url).searchParams.get('code') || new URLSearchParams(hit.body).get('code');
    await new Promise((r) => setTimeout(r, 100));
  }
  return null;
}

async function signIn(page, { username = true } = {}) {
  if (username) await page.fill('input[name=username]', 'alice');
  await page.fill('input[name=password]', password);
  await page.click('form button').catch(() => {});
}

// Exchanges a code at the token endpoint, from a page of the provider's in a tab of
// its own: a failed navigation to an application's callback can land in a tab after
// a newer one.
async function exchange(page, app, code) {
  const tab = await page.context().newPage();
  try {
    await goto(tab, `${ISS}/logged-out`);
    return await tab.evaluate(async ({ iss, body }) => {
      const r = await fetch(`${iss}/oauth/token`, { method: 'POST', body: new URLSearchParams(body) });
      return { status: r.status, json: await r.json() };
    }, { iss: ISS, body: { grant_type: 'authorization_code', code, redirect_uri: callback(app), client_id: app, code_verifier: verifier } });
  } finally {
    await tab.close();
  }
}

async function run(browserType) {
  const name = browserType.name();
  const { browser, ctx, seen } = await newBrowser(browserType);
  const page = await ctx.newPage();
  try {
    // Sign in to an application on the same site.
    let from = seen.callbacks.length;
    await goto(page, appPage(sameSite, '/start', { to: authorize(sameSite) }));
    await page.click('#go');
    await page.waitForURL(/\/login\?id=/);
    await signIn(page);
    const code = await codeAt(seen, sameSite, from);
    check(`${name}: signs in to an application`, !!code, `stuck at ${page.url()}: ${(await page.textContent('body').catch(() => '')).trim().slice(0, 200)}`);
    if (code) {
      const { status, json } = await exchange(page, sameSite, code);
      check(`${name}: the application gets tokens for the code`, status === 200 && !!json.id_token, `${status} ${json.error || ''}`);
    }

    // Another sign-in uses the session, and form_post delivers the code by POST.
    from = seen.callbacks.length;
    await goto(page, authorize(sameSite));
    check(`${name}: a second sign-in uses the session`, !!(await codeAt(seen, sameSite, from)), page.url());
    from = seen.callbacks.length;
    await goto(page, authorize(sameSite, { response_mode: 'form_post' }));
    const posted = await codeAt(seen, sameSite, from);
    check(`${name}: response_mode=form_post posts the code to the application`,
      !!posted && seen.callbacks.slice(from).some((c) => c.method === 'POST'), page.url());

    // The admin page, and saving its settings.
    await goto(page, `${ISS}/admin`);
    if (page.url().includes('/login')) await signIn(page, { username: !!(await page.$('input[name=username]')) });
    await page.waitForURL(/\/admin/);
    check(`${name}: the admin page opens`, new URL(page.url()).pathname === '/admin', page.url());
    await page.click('form[action$="/admin/settings"] button');
    await page.waitForLoadState('load');
    const body = (await page.textContent('body')) || '';
    check(`${name}: the admin settings form is taken`, !/came from another site|expired|Form refused/i.test(body), body.trim().slice(0, 200));

    // Signing out ends the session.
    await goto(page, `${ISS}/logout`);
    await goto(page, authorize(sameSite));
    check(`${name}: after signing out, signing in asks for the password`, page.url().includes('/login') && !!(await page.$('input[name=password]')), page.url());

    // Two sign-in pages opened from an application on another site: the first
    // still works after the second is shown.
    const first = page;
    const second = await ctx.newPage();
    for (const p of [first, second]) {
      await goto(p, appPage(crossSite, '/start', { to: authorize(crossSite) }));
      await p.click('#go');
      await p.waitForURL(/\/login\?id=/);
    }
    from = seen.callbacks.length;
    await signIn(first);
    const crossCode = await codeAt(seen, crossSite, from);
    check(`${name}: a sign-in form still works after another is opened from another site`, !!crossCode,
      (await first.textContent('body').catch(() => '')).trim().slice(0, 200));
    from = seen.callbacks.length;
    await signIn(second);
    check(`${name}: a sign-in form still works after signing in from another tab`, !!(await codeAt(seen, crossSite, from)),
      (await second.textContent('body').catch(() => '')).trim().slice(0, 200));
    await second.close();

    // The application on the other site signs out by POST: that ends the session.
    if (crossCode) {
      const { json } = await exchange(page, crossSite, crossCode);
      from = seen.callbacks.length;
      await goto(page, appPage(crossSite, '/signout', { id_token_hint: json.id_token, post_logout_redirect_uri: `https://${crossSite}/bye` }));
      await page.click('#go').catch(() => {});
      for (let i = 0; i < 50 && !seen.callbacks.slice(from).some((c) => c.url.startsWith(`https://${crossSite}/bye`)); i++) {
        await new Promise((r) => setTimeout(r, 100));
      }
      // In a new tab: the failed navigation to the application's page can land after
      // a new one in the same tab.
      const after = await ctx.newPage();
      await goto(after, authorize(crossSite));
      check(`${name}: signing out by POST from another site ends the session`,
        after.url().includes('/login') && !!(await after.$('input[name=password]')), after.url());
    }

    check(`${name}: no Content-Security-Policy violations`, seen.csp.length === 0, seen.csp.slice(0, 3).join(' | '));
  } catch (e) {
    check(`${name}: runs`, false, String(e).slice(0, 500));
  } finally {
    await browser.close();
  }
}

let status = 1;
try {
  await waitForProvider();
  for (const browserType of [chromium, firefox]) await run(browserType);
  status = results.every((r) => r.pass) ? 0 : 1;
} catch (e) {
  console.error(String(e));
} finally {
  gloauth.kill('SIGTERM');
  app.close();
  if (status !== 0) console.log(`gloauth's log:\n${gloauthLog}`);
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(`${results.filter((r) => r.pass).length} of ${results.length} checks passed`);
process.exit(status);
