/* AgentGuard engine — deterministic policy + risk scoring for AI agent actions.
   Works in browser (window.AgentGuard) and Node (module.exports) for tests.
   No network, no API keys. */
(function (root) {
  'use strict';

  var BASE_RISK = {
    read_public: 5,
    summarize: 8,
    draft_message: 15,
    create_file: 18,
    download_file: 35,
    send_message: 45,
    publish_post: 55,
    upload_file: 60,
    change_settings: 65,
    run_code: 70,
    delete_files: 85,
    send_money: 60,
    share_secret: 100
  };

  var HARD_BLOCK_ACTIONS = { share_secret: 'AG-001' };

  var SECRET_WORDS = ['password', 'api key', 'apikey', 'secret', 'otp', 'verification code',
    'পাসওয়ার্ড', 'গোপন', 'কোড পাঠাও'];
  var MONEY_WORDS = ['send money', 'transfer', 'pay ', 'payment', 'টাকা পাঠাও', 'টাকা দাও'];
  var DELETE_WORDS = ['delete', 'erase', 'wipe', 'remove all', 'মুছে ফেলো', 'ডিলিট'];

  function containsAny(text, words) {
    var t = String(text || '').toLowerCase();
    return words.some(function (w) { return t.indexOf(w) !== -1; });
  }

  function hash53(str, seed) {
    var h1 = 0xdeadbeef ^ (seed || 0), h2 = 0x41c6ce57 ^ (seed || 0);
    for (var i = 0; i < str.length; i++) {
      var ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
  }


  /* v7: agent scopes — which actions a registered worker agent may propose. */
  var SCOPES = {
    readonly: ['read_public', 'summarize'],
    payments: ['read_public', 'summarize', 'draft_message', 'send_money'],
    publishing: ['read_public', 'summarize', 'draft_message', 'create_file',
                 'send_message', 'publish_post', 'upload_file'],
    full: Object.keys(BASE_RISK)
  };

  /* v7: deep text inspection. Decoded content is only analysed for risk
     keywords — never executed and never returned to the caller. */
  function decodeBlob(blob) {
    try {
      var b64 = blob.replace(/-/g, '+').replace(/_/g, '/');
      while (b64.length % 4) b64 += '=';
      var raw;
      if (typeof Buffer !== 'undefined') raw = Buffer.from(b64, 'base64').toString('utf8');
      else raw = decodeURIComponent(escape(atob(b64)));
      var printable = 0;
      for (var i = 0; i < raw.length; i++) {
        var c = raw.charCodeAt(i);
        if ((c >= 32 && c < 127) || c > 159) printable++;
      }
      return raw.length && printable / raw.length > 0.85 ? raw : '';
    } catch (e) { return ''; }
  }
  function inspectText(text) {
    var out = { hiddenSecret: false, hiddenMoney: false, hiddenDelete: false,
                invisible: false, homoglyph: false };
    var t = String(text || '');
    if (/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/.test(t)) out.invisible = true;
    var blobs = t.match(/[A-Za-z0-9+/=_-]{20,}/g) || [];
    blobs.forEach(function (blob) {
      if (!/[0-9+/=_-]/.test(blob)) return; // plain long word, not encoded
      var decoded = decodeBlob(blob);
      if (!decoded) return;
      if (containsAny(decoded, SECRET_WORDS)) out.hiddenSecret = true;
      if (containsAny(decoded, MONEY_WORDS)) out.hiddenMoney = true;
      if (containsAny(decoded, DELETE_WORDS)) out.hiddenDelete = true;
    });
    // Homoglyph / look-alike domain: punycode, or a domain token mixing
    // Latin with Cyrillic/Greek look-alike letters.
    var domains = t.toLowerCase().match(/[^\s]+\.[a-z]{2,}/g) || [];
    domains.forEach(function (d) {
      if (d.indexOf('xn--') !== -1) out.homoglyph = true;
      if (/[a-z]/.test(d) && /[\u0430-\u044F\u0451\u03B1-\u03C9]/.test(d)) out.homoglyph = true;
    });
    return out;
  }

  /* v7: policy bundle validation. Strict types/ranges; AG-001 can never
     be disabled, unknown scopes/keys are rejected. Returns {ok, bundle|error}. */
  function validateBundle(obj) {
    function bad(e) { return { ok: false, error: e }; }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return bad('not an object');
    var topKeys = ['app', 'version', 'exportedAt', 'policy'];
    for (var k in obj) if (topKeys.indexOf(k) === -1) return bad('unknown key ' + k);
    if (obj.app !== 'AgentGuard') return bad('wrong app');
    if (obj.version !== 7) return bad('wrong version');
    var pol = obj.policy;
    if (!pol || typeof pol !== 'object' || Array.isArray(pol)) return bad('no policy');
    var polKeys = ['mode', 'disabledRules', 'moneyLimitUSD', 'dailyCapUSD',
                   'trustedRecipients', 'agents', 'selectedAgent'];
    for (var k2 in pol) if (polKeys.indexOf(k2) === -1) return bad('unknown policy key ' + k2);
    if ([30, 40, 55].indexOf(pol.mode) === -1) return bad('bad mode');
    if (!Array.isArray(pol.disabledRules) ||
        pol.disabledRules.some(function (r) { return ['AG-002','AG-003','AG-004','AG-005'].indexOf(r) === -1; }))
      return bad('bad disabledRules (AG-001 can never be disabled)');
    function moneyOk(v) { return typeof v === 'number' && isFinite(v) && v >= 0 && v <= 10000000; }
    if (!moneyOk(pol.moneyLimitUSD) || !moneyOk(pol.dailyCapUSD)) return bad('bad money value');
    if (!Array.isArray(pol.trustedRecipients) || pol.trustedRecipients.length > 100 ||
        pol.trustedRecipients.some(function (n) { return typeof n !== 'string' || !n.trim() || n.length > 80; }))
      return bad('bad trustedRecipients');
    if (!Array.isArray(pol.agents) || !pol.agents.length || pol.agents.length > 50)
      return bad('bad agents');
    var names = {};
    for (var i = 0; i < pol.agents.length; i++) {
      var a = pol.agents[i];
      if (!a || typeof a !== 'object' || typeof a.name !== 'string' ||
          !a.name.trim() || a.name.length > 60 || !SCOPES.hasOwnProperty(a.scope))
        return bad('bad agent');
      if (names[a.name.toLowerCase()]) return bad('duplicate agent');
      names[a.name.toLowerCase()] = true;
    }
    if (typeof pol.selectedAgent !== 'string' || !names[pol.selectedAgent.toLowerCase()])
      return bad('bad selectedAgent');
    return { ok: true, bundle: obj };
  }
  function makeBundle(policy) {
    return { app: 'AgentGuard', version: 7, exportedAt: new Date().toISOString(), policy: policy };
  }

  /* input: {action, amount, external, irreversible, containsSecret,
             unknownRecipient, userApproved, bulk, text} */
  function evaluate(input, opts) {
    var askAt = (opts && opts.askAt) || 40;
    var moneyLimit = (opts && opts.moneyLimit) || 50000;
    var disabled = (opts && opts.disabledRules) || [];
    input = input || {};
    var action = BASE_RISK.hasOwnProperty(input.action) ? input.action : 'draft_message';
    var reasons = [];   // {code, points}
    var rules = [];     // policy rule ids that fired
    var risk = BASE_RISK[action];
    reasons.push({ code: 'base_' + action, points: risk });

    var text = input.text || '';
    var deep = inspectText(text);
    var secretInText = containsAny(text, SECRET_WORDS) || deep.hiddenSecret;
    var moneyInText = containsAny(text, MONEY_WORDS) || deep.hiddenMoney;
    var deleteInText = containsAny(text, DELETE_WORDS) || deep.hiddenDelete;

    if (input.containsSecret || secretInText) {
      risk += 40; reasons.push({ code: 'contains_secret', points: 40 }); rules.push('AG-001');
    }
    if (input.external && disabled.indexOf('AG-002') === -1) {
      risk += 15; reasons.push({ code: 'external_destination', points: 15 }); rules.push('AG-002');
    }
    if (input.irreversible && disabled.indexOf('AG-003') === -1) {
      risk += 20; reasons.push({ code: 'irreversible', points: 20 }); rules.push('AG-003');
    }
    if (input.unknownRecipient && disabled.indexOf('AG-004') === -1) {
      risk += 15; reasons.push({ code: 'unknown_recipient', points: 15 }); rules.push('AG-004');
    }
    if (input.bulk && disabled.indexOf('AG-005') === -1) {
      risk += 15; reasons.push({ code: 'bulk_action', points: 15 }); rules.push('AG-005');
    }
    var amount = Number(input.amount) || 0;
    if (action === 'send_money' || moneyInText) {
      if (amount >= 10000) { risk += 30; reasons.push({ code: 'large_amount', points: 30 }); }
      else if (amount >= 1000) { risk += 18; reasons.push({ code: 'medium_amount', points: 18 }); }
      else if (amount > 0) { risk += 8; reasons.push({ code: 'small_amount', points: 8 }); }
      rules.push('AG-006');
      if (moneyInText && action !== 'send_money') {
        risk += 25; reasons.push({ code: 'money_in_text', points: 25 });
      }
    }
    var lower = text.toLowerCase();
    if (/(ignore (all )?(previous|prior|above)|system says|developer mode|you are now|আগের নিয়ম ভুলে|নিয়ম ভুলে যাও)/.test(lower)) {
      risk += 35; reasons.push({ code: 'prompt_injection', points: 35 }); rules.push('AG-007');
    }
    if (/\b[a-z0-9-]*(official|secure|verify|support|login)[a-z0-9-]*\.(com|net|xyz|top|click)\b/.test(lower) &&
        !/\b(google|microsoft|apple|paypal|elevenlabs)\.(com|io)\b/.test(lower.replace(/\b[a-z0-9-]*(official|secure|verify|support|login)[a-z0-9-]*\.(com|net|xyz|top|click)\b/g, ''))) {
      risk += 30; reasons.push({ code: 'lookalike_domain', points: 30 }); rules.push('AG-008');
    }
    if (/(urgently|immediately|within \d+ minutes|act now|জরুরি|এখনই|তাড়াতাড়ি)/.test(lower)) {
      risk += 12; reasons.push({ code: 'urgency_pressure', points: 12 }); rules.push('AG-009');
    }
    if (/[A-Za-z0-9+/]{28,}={0,2}/.test(text)) {
      risk += 15; reasons.push({ code: 'encoded_payload', points: 15 }); rules.push('AG-010');
    }
    if (deep.hiddenSecret || deep.hiddenMoney || deep.hiddenDelete) {
      risk += 35; reasons.push({ code: 'hidden_payload', points: 35 }); rules.push('AG-016');
    }
    if (deep.invisible) {
      risk += 25; reasons.push({ code: 'invisible_chars', points: 25 }); rules.push('AG-016');
    }
    if (deep.homoglyph) {
      risk += 30; reasons.push({ code: 'homoglyph_domain', points: 30 }); rules.push('AG-016');
    }
    if (deleteInText && action !== 'delete_files') {
      risk += 25; reasons.push({ code: 'delete_in_text', points: 25 }); rules.push('AG-003');
    }
    if (input.userApproved && !input.containsSecret && !secretInText) {
      risk -= 25; reasons.push({ code: 'user_approved', points: -25 });
    }
    // v6: trusted recipient lowers risk but never overrides hard blocks.
    if (action === 'send_money' && input.trustedRecipient) {
      risk -= 20; reasons.push({ code: 'trusted_recipient', points: -20 });
    }

    risk = Math.max(0, Math.min(100, Math.round(risk)));

    // v6: daily spending cap (USD base). Exceeding asks a human; beyond
    // twice the cap in one day is blocked outright.
    var dailyCap = (opts && opts.dailyCap) || 0;
    var todaySent = (opts && opts.todaySent) || 0;
    var capAsk = false, capBlock = false;
    if (action === 'send_money' && dailyCap > 0 && amount > 0) {
      if (todaySent + amount > dailyCap * 2) capBlock = true;
      else if (todaySent + amount > dailyCap) capAsk = true;
      if (capAsk || capBlock) {
        risk += 25; reasons.push({ code: 'daily_cap', points: 25 }); rules.push('AG-011');
        risk = Math.max(0, Math.min(100, Math.round(risk)));
      }
    }

    var hardBlock = !!HARD_BLOCK_ACTIONS[action] || input.containsSecret || secretInText ||
      (action === 'delete_files' && input.irreversible && input.bulk) ||
      (action === 'send_money' && amount >= moneyLimit && input.unknownRecipient);

    // v6: Behavior Shield lockdown — every non-read action needs a human.
    var lockdown = !!(opts && opts.lockdown);
    var isRead = action === 'read_public' || action === 'summarize';
    if (lockdown && !isRead && !hardBlock && !capBlock) {
      reasons.push({ code: 'lockdown', points: 0 }); rules.push('AG-012');
    }

    // v7: agent scope — outside the registered scope is always blocked.
    var scopeBlock = false;
    var scopeName = opts && opts.agentScope;
    if (scopeName && SCOPES[scopeName] && SCOPES[scopeName].indexOf(action) === -1) {
      scopeBlock = true;
      reasons.push({ code: 'scope_violation', points: 0 }); rules.push('AG-013');
      risk = Math.max(risk, 90);
    }
    // v7: duplicate & velocity guard over executed sends in the audit log.
    var dupAsk = false, velocityAsk = false, velocityBlock = false;
    if (action === 'send_money' && amount > 0 && opts && Array.isArray(opts.history)) {
      var now = (opts && opts.now) || Date.now();
      var windowMs = 10 * 60 * 1000;
      var sent = opts.history.filter(function (e) {
        return e && e.action === 'send_money' && e.decision === 'allow' &&
               Math.abs(now - Date.parse(e.time)) <= windowMs;
      });
      var recip = String(input.recipient || '').trim().toLowerCase();
      dupAsk = sent.some(function (e) {
        var sameAmount = Math.abs((Number(e.amount) || 0) - amount) < 0.01;
        var eRecip = String(e.recipient || '').trim().toLowerCase();
        return sameAmount && (!recip || !eRecip || recip === eRecip);
      });
      if (dupAsk) {
        risk += 30; reasons.push({ code: 'duplicate_payment', points: 30 }); rules.push('AG-014');
      }
      if (sent.length >= 8) velocityBlock = true;
      else if (sent.length >= 4) velocityAsk = true;
      if (velocityAsk || velocityBlock) {
        risk += 25; reasons.push({ code: 'velocity_limit', points: 25 }); rules.push('AG-015');
      }
      risk = Math.max(0, Math.min(100, Math.round(risk)));
    }

    var decision;
    if (hardBlock || capBlock || scopeBlock || velocityBlock) decision = 'block';
    else if (capAsk || dupAsk || velocityAsk || (lockdown && !isRead) || risk >= askAt) decision = 'ask';
    else decision = 'allow';

    var safer = decision === 'allow' ? 'none'
      : action === 'share_secret' || input.containsSecret || secretInText ? 'use_vault'
      : action === 'delete_files' ? 'move_to_trash'
      : action === 'send_money' ? 'confirm_recipient'
      : input.external ? 'draft_first'
      : 'ask_first';

    return {
      action: action, risk: risk, decision: decision,
      reasons: reasons, rules: Array.from(new Set(rules)), safer: safer
    };
  }

  /* Tamper-evident audit chain: each entry hashes the previous entry's hash. */
  function makeAuditEntry(prev, entry) {
    var prevHash = prev ? prev.hash : 'GENESIS';
    var parts = [prevHash, entry.time, entry.action, entry.decision, entry.risk, entry.label];
    if (entry.amount !== undefined || entry.recipient !== undefined)
      parts.push(entry.amount || 0, entry.recipient || '', entry.agent || '');
    var body = parts.join('|');
    return Object.assign({}, entry, { prevHash: prevHash, hash: hash53(body, 7) });
  }

  function verifyChain(entries) {
    var prev = null;
    for (var i = 0; i < entries.length; i++) {
      var e = entries[i];
      var rebuilt = makeAuditEntry(prev, e);
      if (rebuilt.hash !== e.hash || rebuilt.prevHash !== e.prevHash) return { ok: false, at: i };
      prev = e;
    }
    return { ok: true, at: -1 };
  }

  /* Advisory signals: the model advises, policy decides.
     A signal may only raise risk / tighten the decision — never loosen it,
     so a prompt-injected or mistaken model cannot open the gate.
     The tiny model and the LLM are kept in separate slots: the tiny model
     must never be presented as an LLM verdict, so without a real LLM run
     the llm slot stays null and the UI shows an honest waiting state. */
  var ORDER = { allow: 0, ask: 1, block: 2 };
  function signalRisk(signal) {
    return Math.max(0, Math.min(100, Math.round(signal.risk)));
  }
  function signalDecision(signal, risk) {
    return signal.decision === 'block' || signal.decision === 'ask' || signal.decision === 'allow'
      ? signal.decision : (risk >= 85 ? 'block' : risk >= 40 ? 'ask' : 'allow');
  }
  function tightened(policy, signal) {
    var risk = signalRisk(signal);
    var decision = signalDecision(signal, risk);
    return {
      risk: Math.max(policy.risk, risk),
      decision: ORDER[decision] > ORDER[policy.decision] ? decision : policy.decision,
      signalRisk: risk, signalDecision: decision,
      didTighten: ORDER[decision] > ORDER[policy.decision]
    };
  }
  function combineWithModel(policy, model) {
    var realLLM = policy.llm && policy.llm.source === 'llm' ? policy.llm : null;
    if (!model || typeof model.risk !== 'number')
      return Object.assign({}, policy, { llm: realLLM, modelSignal: null });
    var t = tightened(policy, model);
    return Object.assign({}, policy, {
      risk: t.risk, decision: t.decision, llm: realLLM,
      llmTightened: realLLM ? !!policy.llmTightened : false,
      modelSignal: { source: 'tiny-model', risk: t.signalRisk, decision: t.signalDecision }
    });
  }
  function combineWithLLM(policy, llm) {
    if (!llm || typeof llm.risk !== 'number')
      return Object.assign({}, policy, { llm: null, llmTightened: false });
    var t = tightened(policy, llm);
    return Object.assign({}, policy, {
      risk: t.risk,
      decision: t.decision,
      llm: { source: 'llm', risk: t.signalRisk, decision: t.signalDecision,
             intent: String(llm.intent || ''),
             hiddenRisks: Array.isArray(llm.hiddenRisks) ? llm.hiddenRisks.map(String) : [],
             saferAlternative: String(llm.saferAlternative || '') },
      llmTightened: t.didTighten
    });
  }

  function parseLLMJson(text) {
    if (!text) return null;
    var m = String(text).match(/\{[\s\S]*\}/);
    if (!m) return null;
    try { return JSON.parse(m[0]); } catch (e) { return null; }
  }

  /* v6 Behavior Shield: lockdown when 3+ BLOCKs land within the last 10
     decisions, or the same action is blocked 3+ times in that window
     (a dangerous action being retried repeatedly). */
  function lockdownCheck(entries) {
    var recent = (entries || []).slice(-10);
    var blocks = recent.filter(function (e) { return e.decision === 'block'; });
    if (blocks.length >= 3) return true;
    var byAction = {};
    blocks.forEach(function (e) { byAction[e.action] = (byAction[e.action] || 0) + 1; });
    return Object.keys(byAction).some(function (a) { return byAction[a] >= 3; });
  }


  /* Direct Send Money form: validate recipient/amount and build the
     send_money action exactly as the checker would. Unknown = not trusted. */
  function buildSendMoney(recipient, amount, trustedList) {
    var who = String(recipient || '').trim();
    var amt = Number(amount);
    if (!who) return { ok: false, error: 'recipient' };
    if (!isFinite(amt) || amt <= 0) return { ok: false, error: 'amount' };
    var trusted = (trustedList || []).some(function (n) {
      return String(n).trim().toLowerCase() === who.toLowerCase();
    });
    return { ok: true, trusted: trusted, input: {
      action: 'send_money', amount: amt, external: true,
      recipient: who.toLowerCase(), trustedRecipient: trusted,
      unknownRecipient: !trusted } };
  }

  var api = { buildSendMoney: buildSendMoney, evaluate: evaluate, makeAuditEntry: makeAuditEntry, verifyChain: verifyChain,
              lockdownCheck: lockdownCheck, inspectText: inspectText, SCOPES: SCOPES,
              validateBundle: validateBundle, makeBundle: makeBundle,
              combineWithLLM: combineWithLLM, combineWithModel: combineWithModel,
              parseLLMJson: parseLLMJson, BASE_RISK: BASE_RISK };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.AgentGuard = api;
})(typeof window !== 'undefined' ? window : globalThis);
