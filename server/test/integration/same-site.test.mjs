// A WordPress site that registers again (plugin deleted and reinstalled) and
// proves the same domain again keeps its pairwise subjects: returning people
// are recognised. Registration runs in-process with a fake DNS lookup, the
// sign-ins run over HTTP against server.js on the same Postgres.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import { startServer, pgAvailable } from '../helpers/server.mjs';
import { sql, closeDb, TEST_DB } from '../helpers/db.mjs';
import { rnd, freshEmail, verifyEmail, decodeJwtPayload, createTracker } from '../helpers/identity-flow.mjs';
import { mountWpPluginRegistration, siteKey } from '../../wp-plugin-registration.js';

const skip = !pgAvailable() && 'TEST_PG_HOST not set';
if (!skip) {
  process.env.DB_HOST = TEST_DB.host;
  process.env.DB_USER = TEST_DB.user;
  process.env.DB_NAME = TEST_DB.database;
  process.env.DB_PASSWORD = TEST_DB.password;
}
const db = skip ? null : await import('../../db.js');

const track = createTracker();
const clientIds = new Set();
const txt = new Map(); // host → TXT values
let srv; let reg; let regUrl; let ip = 0;

test.before(async () => {
  if (skip) return;
  srv = await startServer({ env: { SMTP_HOST: '', SMTP_USER: '', SMTP_PASS: '' } });
  const app = express();
  app.use(express.json());
  mountWpPluginRegistration(app, {
    db, BASE_URL: 'http://localhost', sendPlatformRegistrationEmail: async () => {},
    resolveTxt: async (host) => (txt.get(host) || []).map((v) => [v]),
  });
  reg = await new Promise((ok) => { const s = app.listen(0, '127.0.0.1', () => ok(s)); });
  regUrl = `http://127.0.0.1:${reg.address().port}`;
});

test.after(async () => {
  if (skip) return;
  const ids = [...clientIds];
  await sql('DELETE FROM authorization_codes WHERE client_id = ANY($1)', [ids]);
  await sql('DELETE FROM connected_platforms WHERE client_id = ANY($1)', [ids]);
  await sql('DELETE FROM oauth_clients WHERE client_id = ANY($1)', [ids]);
  await track.cleanup();
  await srv.stop();
  await new Promise((ok) => reg.close(ok));
  await db.close();
  await closeDb();
});

const call = async (path, body) => (await fetch(regUrl + path, body ? {
  method: 'POST', body: JSON.stringify(body),
  headers: { 'content-type': 'application/json', 'x-forwarded-for': `10.0.0.${++ip}` },
} : undefined)).json();

const redirectOf = (home) => `${home}wp-login.php?iamhmn_oauth=callback`;

async function register(home, email) {
  const r = await call('/hhttps/plugin/register', {
    site_name: 'Same site', homepage_url: home, redirect_uri: redirectOf(home), contact_email: email });
  assert.ok(r.client_id, JSON.stringify(r));
  clientIds.add(r.client_id);
  return r;
}

/** Confirm the e-mail and run the DNS check. */
async function prove(r) {
  await db.oauthClients.confirmEmail(r.client_id);
  txt.set(r.expected_host, [...(txt.get(r.expected_host) || []), r.dns_token]);
  return call(`/hhttps/plugin/dns-check/${r.client_id}`, {});
}

/** One sign-in at the site; returns the subject the site sees, refresh included. */
async function subjectAt(token, clientId, home) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const a = await srv.api('/hhttps/oauth/approve', { method: 'POST', body: {
    token, client_id: clientId, redirect_uri: redirectOf(home), scope: 'openid',
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' } });
  assert.equal(a.status, 200, a.text);
  const t = await srv.api('/hhttps/oauth/token', { method: 'POST', body: {
    grant_type: 'authorization_code', code: new URL(a.json.redirect).searchParams.get('code'),
    redirect_uri: redirectOf(home), client_id: clientId, code_verifier: verifier } });
  assert.equal(t.status, 200, t.text);
  const sub = decodeJwtPayload(t.json.id_token).sub;
  assert.equal(decodeJwtPayload(t.json.access_token).sub, sub);
  if (t.json.refresh_token) {
    const f = await srv.api('/hhttps/oauth/token', { method: 'POST', body: {
      grant_type: 'refresh_token', refresh_token: t.json.refresh_token, client_id: clientId } });
    assert.equal(f.status, 200, f.text);
    assert.equal(decodeJwtPayload(f.json.access_token).sub, sub, 'refresh keeps the subject');
  }
  return sub;
}

async function person(tag) {
  const { sessionId } = await verifyEmail(srv, freshEmail(tag), undefined, track);
  const d = await srv.api('/hhttps/role/declare', { method: 'POST', body: { sessionId } });
  assert.equal(d.status, 200, d.text);
  return d.json.hhttps.token;
}

test('siteKey: www and trailing slash are ignored, subdomain and folder are not', () => {
  assert.equal(siteKey('https://www.Example.org/'), siteKey('https://example.org'));
  assert.notEqual(siteKey('https://shop.example.org/'), siteKey('https://example.org/'));
  assert.notEqual(siteKey('https://example.org/blog/'), siteKey('https://example.org/'));
  assert.equal(siteKey('nonsense'), null);
});

test('registering again keeps the subjects, twice in a row; different people stay different', { skip }, async () => {
  const dom = `s${rnd()}.org`; const home = `https://${dom}/`;
  const anna = await person('anna'); const ben = await person('ben');

  const one = await register(home, `info@${dom}`);
  const p1 = await prove(one);
  assert.equal(p1.verification_status, 'verified');
  assert.deepEqual(p1.previous_client_ids, [], 'first registration has no predecessor');
  const subAnna = await subjectAt(anna, one.client_id, home);
  const subBen = await subjectAt(ben, one.client_id, home);
  assert.notEqual(subAnna, subBen);

  const two = await register(`https://www.${dom}/`, `info@${dom}`.toUpperCase());
  assert.deepEqual((await call(`/hhttps/plugin/status/${two.client_id}`)).previous_client_ids, [], 'nothing before the proof');
  const p2 = await prove(two);
  assert.deepEqual(p2.previous_client_ids, [one.client_id]);

  const three = await register(home, `info@${dom}`);
  await prove(three);
  assert.equal(await subjectAt(anna, three.client_id, home), subAnna, 'Anna is recognised');
  assert.equal(await subjectAt(ben, three.client_id, home), subBen, 'Ben is recognised');
  const st = await call(`/hhttps/plugin/status/${three.client_id}`);
  assert.deepEqual([...st.previous_client_ids].sort(), [one.client_id, two.client_id].sort());
  // the first registration itself is unchanged
  assert.equal(await subjectAt(anna, one.client_id, home), subAnna);
});

test('no takeover without proof, by another subdomain or by another domain', { skip }, async () => {
  const dom = `s${rnd()}.org`; const home = `https://${dom}/`;
  const anna = await person('anna');
  const one = await register(home, `info@${dom}`);
  await prove(one);
  const sub = await subjectAt(anna, one.client_id, home);

  // Same homepage claimed, but no DNS record.
  const thief = await register(home, `x@${dom}`);
  await db.oauthClients.confirmEmail(thief.client_id);
  const failed = await call(`/hhttps/plugin/dns-check/${thief.client_id}`, {});
  assert.equal(failed.dns_verified, false);
  assert.notEqual(await subjectAt(anna, thief.client_id, home), sub);
  // … and once people signed in through it, a later proof changes nothing.
  const before = await subjectAt(anna, thief.client_id, home);
  await prove(thief);
  assert.equal(await subjectAt(anna, thief.client_id, home), before);

  for (const other of [`https://shop.${dom}/`, `https://x${dom}/`]) {
    const o = await register(other, `info@${new URL(other).hostname}`);
    const p = await prove(o);
    assert.equal(p.verification_status, 'verified');
    assert.deepEqual(p.previous_client_ids, []);
    assert.notEqual(await subjectAt(anna, o.client_id, other), sub);
  }
});
