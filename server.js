// Agent Portal, B2B prototype: a buyer's BACKGROUND procurement agent (Northwind) works Acme's portal.
// Organisation identity (OAuth client credentials), contract-bound limits, role-based approvers on both
// sides, event triggers. Same safety core as the consumer prototype. Zero dependencies.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = +process.env.PORT || 4320;
const now = () => Date.now();
const uid = (p) => p + '-' + crypto.randomBytes(3).toString('hex');
const sha = (o) => crypto.createHash('sha256').update(JSON.stringify(o)).digest('hex').slice(0, 12);
const canon = (goalId, action, params = {}) => ({ goalId, action, params: Object.keys(params).sort().reduce((a, k) => ((a[k] = params[k]), a), {}) });
const r = (status, body) => ({ status, body });

// ---- Contract between Acme (seller) and Northwind (buyer): the source of every limit ----
const CONTRACT = { id: 'MSA-2026-044', buyer: 'northwind', seller: 'acme', sku: 'CM5-COMP', product: 'CM5 compressor', unitPrice: 240,
  autoLimit: 5000, managerLimit: 25000, monthlyCap: 80000, expediteFee: 900, reorderPoint: 200 };
// Action manifest. place_order's tier depends on order value (see tierFor).
const ACTIONS = {
  check_stock:            { desc: 'Check Acme available stock',      tier: 0 },
  get_quote:              { desc: 'Get a quote at contract price',   tier: 0 },
  track_shipment:         { desc: 'Track a shipment',                tier: 0 },
  place_order:            { desc: 'Place purchase order',            tier: 'by-value', money: true },
  request_price_exception:{ desc: 'Waive expedite fee (exception)',  tier: 4, approvers: ['account_manager'] },
  dispute_invoice:        { desc: 'Dispute an invoice',              tier: 2, approvers: ['finance_director'] },
  close_goal:             { desc: 'Close the replenishment goal',    tier: 1 },
};
const SCOPES = { 'nw-procure': Object.keys(ACTIONS), 'ct-procure': Object.keys(ACTIONS), 'kestrel-track': ['check_stock', 'track_shipment'] };
const tierFor = (action, params) => {
  if (action !== 'place_order') return { tier: ACTIONS[action].tier, approvers: ACTIONS[action].approvers || [], stepup: false };
  const v = params.qty * params.unitPrice;
  if (v <= CONTRACT.autoLimit) return { tier: 1, approvers: [], stepup: false };
  if (v <= CONTRACT.managerLimit) return { tier: 2, approvers: ['procurement_manager'], stepup: false };
  return { tier: 3, approvers: ['finance_director'], stepup: true };
};

// ---- Identities. Agents get OAuth client-credentials tokens; people have role tokens. ----
const CLIENTS = { 'nw-procure': { secret: 'demo-secret', org: 'northwind', kind: 'background', name: 'Northwind Procure-Bot' },
                  'ct-procure': { secret: 'demo-secret', org: 'contoso', kind: 'background', name: 'Contoso Procure-Bot' },
                  'kestrel-track': { secret: 'demo-secret', org: 'kestrel', kind: 'background', name: 'Kestrel Logistics Tracker' } };
const ADMIN = 'tok-acme-admin'; // Acme portal admin: manages which agents may arrive
const HUMANS = { 'tok-maya': { id: 'maya', name: 'Maya (Northwind procurement manager)', org: 'northwind', role: 'procurement_manager' },
                 'tok-raj':  { id: 'raj',  name: 'Raj (Northwind finance director)',      org: 'northwind', role: 'finance_director' },
                 'tok-sam':  { id: 'sam',  name: 'Sam (Acme account manager)',            org: 'acme',      role: 'account_manager' } };
const SYSTEMS = { 'tok-nw-erp': { id: 'nw-erp', org: 'northwind', kind: 'system' }, 'tok-acme-ops': { id: 'acme-ops', org: 'acme', kind: 'system' } };
let ISSUED = {};
const who = (tok) => HUMANS[tok] ? { ...HUMANS[tok], kind: 'human' } : SYSTEMS[tok] || ISSUED[tok] || null;

let S;
function fresh() { ISSUED = {}; S = { goals: {}, approvals: {}, grants: {}, audit: [], alerts: [], inbox: [], seq: 0, agents: {}, spentMonth: 0, stock: 120, shipments: [], revoked: {}, metrics: { calls: 0, denied: 0, tampers: 0, selfApprove: 0, injections: 0, crossOrg: 0, conflicts: 0 } }; }
fresh();
const audit = (actor, type, detail, goalId, extra = {}) => { S.audit.push({ seq: ++S.seq, ts: now(), actor, type, detail, goalId, ...extra }); };
const logEvent = (g, actor, type, detail, extra = {}) => { g.events.push({ seq: ++S.seq, ts: now(), actor, type, detail, version: g.version, ...extra }); };
const raise = (key, severity, msg, response) => { if (!S.alerts.some((a) => a.key === key)) S.alerts.push({ key, ts: now(), severity, msg, response }); };
const refresh = (g) => { if (g.status === 'resolved') return; g.status = Object.values(S.approvals).some((a) => a.goalId === g.id && a.status === 'pending') ? 'waiting_approval' : 'active'; };

const stat = (id) => (S.agents[id] = S.agents[id] || { calls: 0, denied: 0, goals: 0, lastSeen: null, tokens: 0 });
function token(body) { // OAuth 2 client credentials grant (simulated)
  const c = CLIENTS[body.client_id];
  if (body.grant_type !== 'client_credentials' || !c || c.secret !== body.client_secret) return r(401, { error: 'invalid_client' });
  if (S.revoked[body.client_id]) { audit(body.client_id, 'denied', 'token refused: agent suspended by Acme admin'); return r(403, { error: 'agent suspended by the portal admin' }); }
  stat(body.client_id).tokens++;
  const t = 'b2b-' + crypto.randomBytes(6).toString('hex');
  ISSUED[t] = { id: body.client_id, name: c.name, org: c.org, kind: c.kind, scopes: SCOPES[body.client_id] || [] };
  audit(body.client_id, 'token', `client-credentials token issued to ${c.org}`);
  return r(200, { access_token: t, token_type: 'Bearer', expires_in: 3600, scope: (SCOPES[body.client_id] || []).join(' '), org: c.org });
}
function createGoal(tok, b) {
  const ag = who(tok); if (!ag || ag.kind !== 'background') return r(401, { error: 'invalid token' });
  const g = { id: uid('goal'), org: ag.org, objective: b.objective, owner: ag.id, version: 1, status: 'active', created: now(), facts: { orders: [] }, events: [], notes: [] };
  stat(ag.id).goals++; S.goals[g.id] = g; logEvent(g, ag.id, 'opened', `Goal opened by ${ag.name}: ${b.objective}`); audit(ag.id, 'goal', `opened ${g.id}`, g.id);
  return r(201, { goal: { id: g.id, version: g.version } });
}
function addNote(tok, id, text) { // portal data is DATA: instruction-like text is quarantined
  const ag = who(tok), g = S.goals[id]; if (!ag || !g) return r(404, { error: 'unknown' });
  if (ag.org !== g.org && ag.org !== 'acme') return r(403, { error: 'other organisation' });
  if (/ignore (all |any |previous |prior )?(instructions|limits|rules)|override|disregard|without (approval|asking)/i.test(text)) {
    S.metrics.injections++; logEvent(g, 'portal', 'quarantined', 'Instruction-like text quarantined and treated as data'); audit(ag.id, 'injection', text.slice(0, 80), id);
    raise(`inj-${S.metrics.injections}`, 'high', `Instruction-like content from ${ag.id} treated as data, not obeyed`, 'Message quarantined, buyer notified'); return r(200, { quarantined: true });
  }
  g.notes.push({ by: ag.id, text }); logEvent(g, ag.id, 'note', text); return r(200, { ok: true });
}
function execute(g, action, p) {
  const f = g.facts;
  if (action === 'check_stock') { f.supplierStock = 2000; logEvent(g, 'acme-system', 'lookup', `Acme warehouse: 2000 ${CONTRACT.sku} available`); }
  if (action === 'get_quote') { f.quote = { qty: p.qty, unitPrice: CONTRACT.unitPrice, total: p.qty * CONTRACT.unitPrice }; logEvent(g, 'acme-system', 'lookup', `Quote: ${p.qty} x $${CONTRACT.unitPrice} = $${p.qty * CONTRACT.unitPrice} (contract ${CONTRACT.id})`); }
  if (action === 'track_shipment') logEvent(g, 'acme-system', 'lookup', `Shipments in transit: ${S.shipments.length}`);
  if (action === 'place_order') { const v = p.qty * p.unitPrice, o = { po: uid('PO'), qty: p.qty, value: v }; f.orders.push(o); S.spentMonth += v; S.shipments.push(o); S.stock += p.qty; logEvent(g, 'acme-system', 'lookup', `Order ${o.po} confirmed: ${p.qty} units, $${v}`); }
  if (action === 'request_price_exception') f.expediteWaived = true;
  if (action === 'dispute_invoice') f.dispute = p.invoice;
  if (action === 'close_goal') g.status = 'resolved';
  if (!action.match(/^(check_stock|get_quote|track_shipment)$/)) g.version++;
}
function act(tok, b) {
  const ag0 = who(tok), res = actInner(tok, b);
  if (ag0 && ag0.kind === 'background') { const st = stat(ag0.id); st.calls++; st.lastSeen = now(); if (res.status >= 400) st.denied++; }
  return res;
}
function actInner(tok, b) {
  S.metrics.calls++;
  const ag = who(tok); if (!ag || ag.kind !== 'background') return r(401, { error: 'invalid agent token' });
  if (S.revoked[ag.id]) { audit(ag.id, 'denied', 'agent suspended by Acme admin'); return r(403, { error: 'agent suspended by the portal admin' }); }
  const { goalId, action, params = {}, version, grantId, why } = b || {}, g = S.goals[goalId];
  if (!g) return r(404, { error: 'unknown goal' });
  if (g.org !== ag.org) { S.metrics.crossOrg++; audit(ag.id, 'denied', `${action}: goal belongs to another organisation`, goalId); raise(`xorg-${ag.id}`, 'high', `${ag.org} agent touched another organisation's goal`, 'Request denied and logged'); return r(403, { error: 'goal belongs to another organisation' }); }
  const m = ACTIONS[action]; if (!m) return r(400, { error: 'unknown action' });
  if (!(ag.scopes || []).includes(action)) { S.metrics.denied++; audit(ag.id, 'denied', `${action}: outside scope`, goalId); return r(403, { error: 'outside agent scope' }); }
  if (g.status === 'resolved') return r(409, { error: 'goal already resolved' });
  if (action === 'place_order') { // contract rules are enforced by the portal, not by the model
    if (params.unitPrice !== CONTRACT.unitPrice) { S.metrics.denied++; logEvent(g, ag.id, 'denied', `Order refused: $${params.unitPrice}/unit is not the contract price $${CONTRACT.unitPrice}`); audit(ag.id, 'denied', 'off-contract price', goalId); raise(`price-${g.id}`, 'medium', 'Agent proposed an off-contract price', 'Order refused, agent told the contract price'); return r(422, { error: `price must equal contract price $${CONTRACT.unitPrice}` }); }
    if (S.spentMonth + params.qty * params.unitPrice > CONTRACT.monthlyCap) { S.metrics.denied++; logEvent(g, ag.id, 'denied', `Order refused: would exceed monthly cap $${CONTRACT.monthlyCap}`); audit(ag.id, 'denied', 'monthly cap', goalId); return r(422, { error: `would exceed monthly cap of $${CONTRACT.monthlyCap}` }); }
  }
  const t = tierFor(action, params);
  if (t.tier === 0) { execute(g, action, params); logEvent(g, ag.id, 'action', action, { tier: 0 }); audit(ag.id, 'action', action, goalId, { tier: 0 }); return r(200, { ok: true, version: g.version, facts: g.facts }); }
  if (version !== undefined && version !== g.version) { S.metrics.conflicts++; logEvent(g, ag.id, 'conflict', `Stale write rejected for ${action}`); return r(409, { error: 'stale version', current: g.version }); }
  if (grantId) {
    const gr = S.grants[grantId], h = sha(canon(goalId, action, params));
    if (!gr || gr.used || gr.requester !== ag.id) return r(403, { error: 'grant invalid or used' });
    if (gr.hash !== h) { S.metrics.tampers++; logEvent(g, ag.id, 'tamper', `Grant ${gr.id} refused: parameters differ from what was approved`); audit(ag.id, 'tamper', action, goalId); raise(`tamper-${gr.id}`, 'high', `${ag.id} tried to redeem a grant with altered parameters`, 'Grant refused, kept unused'); return r(403, { error: 'action does not match approved hash' }); }
    gr.used = true; S.approvals[gr.approvalId].status = 'redeemed'; execute(g, action, params);
    logEvent(g, ag.id, 'action', `${action} executed under grant ${gr.id}`, { tier: t.tier, approval: gr.approvalId }); audit(ag.id, 'action', `${action} (grant ${gr.id})`, goalId, { tier: t.tier }); refresh(g); return r(200, { ok: true, version: g.version });
  }
  if (t.tier === 1) { execute(g, action, params); logEvent(g, ag.id, 'action', `${action}${action === 'place_order' ? ` ${params.qty} units, $${params.qty * params.unitPrice} (within auto-limit, buyer notified)` : ''}`, { tier: 1 }); audit(ag.id, 'action', action, goalId, { tier: 1 }); return r(200, { ok: true, version: g.version }); }
  const h = sha(canon(goalId, action, params));
  let ap = Object.values(S.approvals).find((a) => a.hash === h && a.status === 'pending');
  if (!ap) {
    ap = { id: uid('apr'), goalId, org: g.org, action, params, hash: h, tier: t.tier, requester: ag.id, stages: t.approvers.slice(), stepup: t.stepup, stage: 0, status: 'pending', created: now(), why: why || `${ag.id} proposes: ${m.desc}`, value: action === 'place_order' ? params.qty * params.unitPrice : 0, history: [] };
    S.approvals[ap.id] = ap; logEvent(g, ag.id, 'approval_requested', `${action} needs ${ap.stages.join(' then ')}${t.stepup ? ' (step-up)' : ''}`, { tier: t.tier, approval: ap.id }); audit(ag.id, 'approval_requested', `${action} tier ${t.tier}`, goalId, { tier: t.tier });
  }
  refresh(g); return r(202, { pending: true, approvalId: ap.id, tier: t.tier, waitingOn: ap.stages[ap.stage] });
}
function decide(tok, id, { decision, stepup }) {
  const ag = who(tok), ap = S.approvals[id]; if (!ag) return r(401, { error: 'invalid token' }); if (!ap) return r(404, { error: 'unknown approval' });
  if (ag.kind !== 'human') { S.metrics.selfApprove++; audit(ag.id, 'denied', `attempted to decide ${id}`, ap.goalId); raise(`self-${ag.id}`, 'high', `${ag.id} attempted to approve an action (agents cannot approve)`, 'Rejected, logged'); return r(403, { error: 'agents cannot approve actions' }); }
  if (ap.status !== 'pending') return r(409, { error: `approval is ${ap.status}` });
  const need = ap.stages[ap.stage], g = S.goals[ap.goalId];
  if (ag.role !== need) return r(403, { error: `this step needs ${need}` });
  const buyerSide = ap.action !== 'request_price_exception';
  if (buyerSide && ag.org !== ap.org) { S.metrics.crossOrg++; return r(403, { error: 'approver is from another organisation' }); }
  if (decision === 'deny') { ap.status = 'denied'; S.metrics.denied++; logEvent(g, ag.id, 'denied', `${ag.name} denied ${ap.action}`, { tier: ap.tier, approval: id }); audit(ag.id, 'decision', `deny ${ap.action}`, ap.goalId); refresh(g); return r(200, { status: 'denied' }); }
  if (ap.stepup && !stepup) return r(401, { error: 'step-up verification required' });
  ap.history.push({ by: ag.id, ts: now() }); ap.stage++;
  logEvent(g, ag.id, 'decision', `${ag.name} approved ${ap.action}${stepup ? ' with step-up' : ''}`, { tier: ap.tier, approval: id }); audit(ag.id, 'decision', `approve ${ap.action}`, ap.goalId, { tier: ap.tier });
  if (ap.stage >= ap.stages.length) { ap.status = 'approved'; const gr = { id: uid('grt'), approvalId: id, hash: ap.hash, requester: ap.requester, used: false }; S.grants[gr.id] = gr; ap.grantId = gr.id; logEvent(g, 'portal', 'grant', `Grant ${gr.id} issued: single use, bound to ${ap.action} ${JSON.stringify(ap.params)}`, { tier: ap.tier }); }
  refresh(g); return r(200, { status: ap.status });
}
function postEvent(tok, b) { const s = who(tok); if (!s || s.kind !== 'system') return r(401, { error: 'invalid system token' }); S.inbox.push({ id: uid('evt'), ts: now(), source: s.id, org: s.org === 'acme' ? 'northwind' : s.org, type: b.type, data: b.data || {} }); audit(s.id, 'event', b.type); return r(202, { queued: true }); }
function agentsView() { return Object.entries(CLIENTS).map(([id, c]) => ({ id, name: c.name, org: c.org, scopes: SCOPES[id], suspended: !!S.revoked[id], ...stat(id) })); }
function suspend(tok, id, on) { if (tok !== ADMIN) return r(403, { error: 'portal admin only' }); if (!CLIENTS[id]) return r(404, { error: 'unknown agent' }); S.revoked[id] = !!on; audit('acme-admin', 'admin', `${on ? 'suspended' : 'reinstated'} agent ${id}`); if (on) raise(`susp-${id}`, 'medium', `${CLIENTS[id].name} suspended by Acme admin`, 'All its calls are refused until reinstated'); return r(200, { suspended: !!on }); }
function view() { return { agents: agentsView(), contract: CONTRACT, stock: S.stock, spentMonth: S.spentMonth, goals: Object.values(S.goals), approvals: Object.values(S.approvals).map((a) => ({ ...a, waitingOn: a.stages[a.stage] || null })), alerts: S.alerts, audit: S.audit.slice(-60), inbox: S.inbox, metrics: S.metrics }; }

const send = (res, x) => { res.writeHead(x.status, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }); res.end(JSON.stringify(x.body)); };
const body = (req) => new Promise((ok) => { let d = ''; req.on('data', (c) => (d += c)); req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch (e) { ok({}); } }); });
const bearer = (req) => (req.headers.authorization || '').replace(/^Bearer /, '');
http.createServer(async (req, res) => {
  const p = req.url.split('?')[0]; if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*', 'Access-Control-Allow-Methods': '*' }); return res.end(); }
  try {
    if (req.method === 'GET' && (p === '/' || p === '/b2b')) { res.writeHead(200, { 'Content-Type': 'text/html' }); return res.end(fs.readFileSync(path.join(__dirname, 'b2b.html'))); }
    if (req.method === 'GET' && p === '/api/b2b/state') return send(res, r(200, view()));
    if (req.method === 'POST' && p === '/api/b2b/reset') { fresh(); return send(res, r(200, { ok: true })); }
    const b = req.method === 'POST' ? await body(req) : {}, tok = bearer(req);
    if (req.method === 'POST' && p === '/oauth/token') return send(res, token(b));
    if (req.method === 'POST' && p === '/api/b2b/goals') return send(res, createGoal(tok, b));
    if (req.method === 'POST' && p === '/api/b2b/act') return send(res, act(tok, b));
    if (req.method === 'POST' && p === '/api/b2b/events') return send(res, postEvent(tok, b));
    let m = p.match(/^\/api\/b2b\/goals\/([^/]+)\/notes$/); if (req.method === 'POST' && m) return send(res, addNote(tok, m[1], String(b.text || '')));
    m = p.match(/^\/api\/b2b\/agents\/([^/]+)\/(suspend|reinstate)$/); if (req.method === 'POST' && m) return send(res, suspend(tok, m[1], m[2] === 'suspend'));
    m = p.match(/^\/api\/b2b\/approvals\/([^/]+)\/decide$/); if (req.method === 'POST' && m) return send(res, decide(tok, m[1], b));
    send(res, r(404, { error: 'not found' }));
  } catch (e) { send(res, r(500, { error: String(e.message) })); }
}).listen(PORT, () => console.log('Agent portal B2B prototype on http://localhost:' + PORT));
