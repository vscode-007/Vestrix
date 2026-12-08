const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const fs = require('node:fs');
const vm = require('node:vm');
const { createDatabase } = require('../server/db');
const { createApp } = require('../server/app');
const { hashPassword } = require('../server/lib/crypto');
const { createSubscription } = require('../server/services/memberships');
const { nowIso } = require('../server/lib/helpers');

const encryptionKey = Buffer.alloc(32, 9);
const forwardedHttps = { 'X-Forwarded-Proto': 'https' };

async function addVerifiedAdmin(db) {
  const email = 'preview-cookie-admin@example.test';
  const password = 'Preview-cookie-login-test-2026!';
  const country = db.prepare("SELECT id FROM countries WHERE code='NG'").get();
  const state = db.prepare("SELECT id FROM states WHERE country_id=:country AND name='Rivers'").get({ country: country.id });
  const city = db.prepare("SELECT id FROM cities WHERE state_id=:state AND name='Port Harcourt'").get({ state: state.id });
  const adminRole = db.prepare("SELECT id FROM admin_roles WHERE slug='super_admin'").get();
  const createdAt = nowIso();
  const passwordHash = await hashPassword(password);
  const inserted = db.prepare(`INSERT INTO users
    (full_name,username,email,phone,password_hash,country_id,state_id,city_id,referral_code,admin_role_id,status,email_verified_at,created_at,updated_at)
    VALUES ('Preview Cookie Admin','preview_cookie_admin',:email,'+2348012345678',:password,:country,:state,:city,'VXPREVIEWCOOKIE',:role,'active',:now,:now,:now)`)
    .run({ email, password: passwordHash, country: country.id, state: state.id, city: city.id, role: adminRole.id, now: createdAt });
  const plan = db.prepare('SELECT * FROM membership_plans WHERE level=0').get();
  createSubscription(db, { userId: inserted.lastInsertRowid, plan, startsAt: createdAt });
  return { email, password };
}

function sessionCookie(response) {
  const setCookie = (response.headers['set-cookie'] || []).find((value) => value.startsWith('vestrix.sid='));
  assert.ok(setCookie, 'session bootstrap returns a session cookie');
  return { setCookie, cookie: setCookie.split(';', 1)[0] };
}

test('embedded-preview admin login reaches the admin overview and protects post-login writes', async (t) => {
  const db = await createDatabase(':memory:');
  t.after(() => db.close());
  const admin = await addVerifiedAdmin(db);
  const app = createApp({
    db,
    env: {
      NODE_ENV: 'development',
      TRUST_PROXY: '1',
      PUBLIC_BASE_URL: 'https://preview.example.test',
      SESSION_SECRET: 'embedded-preview-session-secret-2026',
    },
    encryptionKey,
  });

  // The browser starts these bootstrap requests with no session cookie.
  const [session, publicConfig, countries] = await Promise.all([
    request(app).get('/api/auth/session').expect(200),
    request(app).get('/api/public-config').set(forwardedHttps).expect(200),
    request(app).get('/api/locations/countries').set(forwardedHttps).expect(200),
  ]);
  const { setCookie, cookie } = sessionCookie(session);
  assert.match(setCookie, /; Secure(?:;|$)/i);
  assert.match(setCookie, /; SameSite=None(?:;|$)/i);
  assert.match(setCookie, /; Partitioned(?:;|$)/i);
  assert.match(session.headers['cache-control'], /no-store/i);
  assert.equal(publicConfig.headers['set-cookie'], undefined);
  assert.equal(countries.headers['set-cookie'], undefined);
  assert.ok(session.body.csrfToken, 'bootstrap returns a session-bound CSRF token');

  const crossSiteLogin = await request(app)
    .post('/api/auth/login')
    .set(forwardedHttps)
    .set('Sec-Fetch-Site', 'cross-site')
    .set('Cookie', cookie)
    .send({ email: admin.email, password: admin.password })
    .expect(403);
  assert.equal(crossSiteLogin.body.error.code, 'CROSS_SITE_LOGIN');

  let markAnalyticsResponseReady;
  let releaseAnalyticsResponse;
  const analyticsResponseReady = new Promise((resolve) => { markAnalyticsResponseReady = resolve; });
  const analyticsResponseRelease = new Promise((resolve) => { releaseAnalyticsResponse = resolve; });
  const delayedAnalyticsApp = (req, res) => {
    if (req.method === 'POST' && req.url.split('?')[0] === '/api/analytics/event') {
      const originalEnd = res.end;
      res.end = function delayedEnd(...args) {
        markAnalyticsResponseReady();
        analyticsResponseRelease.then(() => originalEnd.apply(this, args));
        return this;
      };
    }
    return app(req, res);
  };
  const inFlightAnalytics = request(delayedAnalyticsApp)
    .post('/api/analytics/event')
    .set(forwardedHttps)
    .set('Cookie', cookie)
    .set('X-CSRF-Token', session.body.csrfToken)
    .send({ path: '/sign-in' })
    .then((response) => response);
  await analyticsResponseReady;

  const login = await request(app)
    .post('/api/auth/login')
    .set(forwardedHttps)
    .set('Sec-Fetch-Site', 'same-origin')
    .set('Cookie', cookie)
    .send({ email: admin.email, password: admin.password })
    .expect(200);
  releaseAnalyticsResponse();
  const preLoginAnalytics = await inFlightAnalytics;
  assert.equal(preLoginAnalytics.status, 202);
  assert.equal(preLoginAnalytics.headers['set-cookie'], undefined, 'a delayed anonymous response cannot overwrite the login cookie');
  assert.equal(login.body.user.email, admin.email);
  assert.equal(login.body.user.role, 'super_admin');
  assert.ok(login.body.membership?.name, 'login returns the membership snapshot without another session request');
  assert.match(login.headers['cache-control'], /no-store/i);
  assert.ok(login.body.csrfToken, 'login rotates the CSRF token after session regeneration');

  const { setCookie: loginSetCookie, cookie: loggedInCookie } = sessionCookie(login);
  assert.match(loginSetCookie, /; Secure(?:;|$)/i);
  assert.match(loginSetCookie, /; SameSite=None(?:;|$)/i);
  assert.match(loginSetCookie, /; Partitioned(?:;|$)/i);
  const confirmedSession = await request(app)
    .get('/api/auth/session')
    .set(forwardedHttps)
    .set('Cookie', loggedInCookie)
    .expect(200);
  assert.equal(confirmedSession.body.user.email, admin.email);
  assert.equal(confirmedSession.headers['set-cookie'], undefined, 'dashboard bootstrap does not rotate the authenticated cookie');
  const adminOverview = await request(app)
    .get('/api/admin/overview')
    .set('Cookie', loggedInCookie)
    .expect(200);
  assert.ok(adminOverview.body.users.total >= 1, 'the signed-in administrator can load the admin landing page');
  assert.equal(adminOverview.headers['set-cookie'], undefined, 'dashboard loading does not replace the authenticated cookie');
  const adminUsersPage = await request(app)
    .get('/api/admin/users')
    .set('Cookie', loggedInCookie)
    .expect(200);
  assert.ok(adminUsersPage.body.items.some((user) => user.email === admin.email), 'the same session survives navigation to another admin view');
  assert.equal(adminUsersPage.headers['set-cookie'], undefined, 'admin navigation does not rotate the authenticated cookie');
  const sessionAfterNavigation = await request(app)
    .get('/api/auth/session')
    .set('Cookie', loggedInCookie)
    .expect(200);
  assert.equal(sessionAfterNavigation.body.user.email, admin.email);

  const missingPostLoginToken = await request(app)
    .post('/api/auth/logout')
    .set(forwardedHttps)
    .set('Sec-Fetch-Site', 'same-origin')
    .set('Cookie', loggedInCookie)
    .send({})
    .expect(403);
  assert.equal(missingPostLoginToken.body.error.code, 'CSRF_INVALID');

  await request(app)
    .post('/api/auth/logout')
    .set(forwardedHttps)
    .set('Sec-Fetch-Site', 'same-origin')
    .set('Cookie', loggedInCookie)
    .set('X-CSRF-Token', login.body.csrfToken)
    .send({})
    .expect(200);
});

test('browser API omits the pre-auth token on login and resumes token protection afterward', async () => {
  const source = fs.readFileSync(require.resolve('../public/base.js'), 'utf8');
  const start = source.indexOf('async function api(');
  const end = source.indexOf('\nfunction toast(', start);
  assert.ok(start >= 0 && end > start, 'browser API helper exists');
  const calls = [];
  const context = {
    state: { csrf: 'stale-pre-auth-token' },
    fetch: async (path, options) => {
      calls.push({ path, headers: options.headers });
      return {
        ok: true,
        headers: { get: () => 'application/json' },
        json: async () => path === '/api/auth/login' ? { csrfToken: 'fresh-post-login-token' } : {},
      };
    },
  };
  vm.runInNewContext(`${source.slice(start, end)}\nthis.api = api;`, context);

  await context.api('/api/auth/login', { method: 'POST', body: { email: 'member@example.test', password: 'test-only' } });
  assert.equal(calls[0].headers['X-CSRF-Token'], undefined);
  assert.equal(context.state.csrf, 'fresh-post-login-token');
  await context.api('/api/auth/logout', { method: 'POST', body: {} });
  assert.equal(calls[1].headers['X-CSRF-Token'], 'fresh-post-login-token');
});

test('login UI uses the authenticated response without starting a competing hashchange refresh', async () => {
  const source = fs.readFileSync(require.resolve('../public/app.js'), 'utf8');
  const start = source.indexOf("case 'login':");
  const end = source.indexOf("case 'register':", start);
  assert.ok(start >= 0 && end > start, 'login submit handler exists');
  const loginFlow = source.slice(start, end);
  assert.match(loginFlow, /state\.membership=result\.membership/);
  assert.match(loginFlow, /state\.route=isAdmin\(\)\?'admin':'dashboard'/);
  assert.match(loginFlow, /history\.replaceState/);
  assert.doesNotMatch(loginFlow, /refreshSession\(\)/);
  assert.ok(loginFlow.indexOf('history.replaceState') < loginFlow.indexOf('render()'));

  const baseSource = fs.readFileSync(require.resolve('../public/base.js'), 'utf8');
  const routeStart = baseSource.indexOf('async function render()');
  const routeBodyStart = baseSource.indexOf('{', routeStart);
  let routeDepth = 0;
  let routeEnd = -1;
  for (let index = routeBodyStart; index < baseSource.length; index += 1) {
    if (baseSource[index] === '{') routeDepth += 1;
    if (baseSource[index] === '}' && --routeDepth === 0) { routeEnd = index + 1; break; }
  }
  assert.ok(routeStart >= 0 && routeEnd > routeStart, 'authenticated route normalization exists');
  const routeContext = {
    state: { user: { role: 'super_admin' }, route: 'dashboard', authMode: 'home' },
    isAdmin: () => Boolean(routeContext.state.user && routeContext.state.user.role !== 'user'),
    renderShell: () => { routeContext.shellRendered = true; },
    renderPublicHome: () => { routeContext.publicPageRendered = true; },
    renderAuth: () => { routeContext.authPageRendered = true; },
  };
  vm.runInNewContext(`${baseSource.slice(routeStart, routeEnd)}\nthis.render = render;`, routeContext);
  await routeContext.render();
  assert.equal(routeContext.state.route, 'admin');
  assert.equal(routeContext.shellRendered, true);
  assert.equal(routeContext.authPageRendered, undefined);
});

test('plain HTTP localhost sessions keep a non-secure Lax cookie', async (t) => {
  const db = await createDatabase(':memory:');
  t.after(() => db.close());
  const app = createApp({
    db,
    env: {
      NODE_ENV: 'test',
      SESSION_SECRET: 'localhost-session-secret-2026',
    },
    encryptionKey,
  });

  const response = await request(app).get('/api/auth/session').expect(200);
  const { setCookie } = sessionCookie(response);
  assert.doesNotMatch(setCookie, /; Secure(?:;|$)/i);
  assert.match(setCookie, /; SameSite=Lax(?:;|$)/i);
  assert.doesNotMatch(setCookie, /; Partitioned(?:;|$)/i);
});
