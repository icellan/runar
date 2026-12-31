let state = null;
let busy = false;

// ---------------------------------------------------------------------------
// Language selection + playground (M17)
// ---------------------------------------------------------------------------
//
// The backend dispatches Rúnar source parsing on the file extension, so the
// frontend just passes the short language key through to /api/init and
// /api/compile. The supported set matches compiler.go#sourceLangs:
//   ts, sol, move, go, rs, py, rb, zig, java.
//
// R-154: the starter templates used to live here as string literals, and
// there were two of them — java and ts — with `|| PLAYGROUND_TEMPLATES.java`
// covering the other seven. Choosing Ruby and clicking "Load Template" handed
// back Java source, which was then submitted as `P2PKH.runar.rb` and rejected.
// The failure looked like the user's mistake.
//
// Seven more literals here would be the same bug with a longer fuse: one copy
// per language, none of them compiled by anything. `/api/template` serves the
// per-language PriceBet source the backend already resolves from disk and
// compiles on every round, so a template that stops working is a broken
// example contract rather than a stale string in a script tag.

function selectedInitLang() {
  const el = document.getElementById('lang-select');
  return (el && el.value) || 'ts';
}

function selectedPlaygroundLang() {
  const el = document.getElementById('pg-lang-select');
  return (el && el.value) || 'java';
}

function togglePlayground() {
  const init = document.getElementById('init-screen');
  const pg = document.getElementById('playground-screen');
  if (pg.classList.contains('hidden')) {
    init.classList.add('hidden');
    pg.classList.remove('hidden');
    if (!document.getElementById('pg-source').value) {
      loadTemplate();
    }
  } else {
    pg.classList.add('hidden');
    init.classList.remove('hidden');
  }
}

async function loadTemplate() {
  const lang = selectedPlaygroundLang();
  const ta = document.getElementById('pg-source');
  const res = document.getElementById('pg-result');
  while (res.firstChild) res.removeChild(res.firstChild);
  try {
    const data = await api('GET', '/api/template?lang=' + encodeURIComponent(lang));
    ta.value = data.source;
  } catch (e) {
    // Leave the editor untouched rather than substituting another language's
    // source — that substitution is the bug this replaced.
    const err = document.createElement('div');
    err.className = 'pg-err';
    err.textContent = 'No template for ' + lang + ': ' + e.message;
    res.appendChild(err);
  }
}

function pgResultAppendLabel(parent, text) {
  const d = document.createElement('div');
  d.className = 'pg-label';
  d.textContent = text;
  parent.appendChild(d);
}

function pgResultAppendPre(parent, text, cls) {
  const pre = document.createElement('pre');
  pre.className = cls;
  pre.textContent = text;
  parent.appendChild(pre);
}

// R-214: the ANF IR reached the browser and was thrown away there too. Hex and
// ASM say WHAT a contract compiles to; the A-Normal Form says why — which
// binding became which push, where the constant folder fired, what the
// fixed-array expansion produced. Collapsed by default so the common case
// (glance at the hex) is unchanged.
function pgResultAppendAnf(parent, anf) {
  if (!anf) return;
  const details = document.createElement('details');
  details.className = 'pg-anf';
  const summary = document.createElement('summary');
  const methodCount = Array.isArray(anf.methods) ? anf.methods.length : 0;
  summary.textContent = 'ANF IR (' + methodCount + ' method' +
    (methodCount === 1 ? '' : 's') + ')';
  details.appendChild(summary);
  const pre = document.createElement('pre');
  pre.className = 'pg-ir';
  pre.textContent = JSON.stringify(anf, null, 2);
  details.appendChild(pre);
  parent.appendChild(details);
}

async function compileSource() {
  const lang = selectedPlaygroundLang();
  const source = document.getElementById('pg-source').value;
  const resultEl = document.getElementById('pg-result');
  while (resultEl.firstChild) resultEl.removeChild(resultEl.firstChild);
  const spinner = document.createElement('div');
  spinner.className = 'pg-status';
  const spinnerIcon = document.createElement('span');
  spinnerIcon.className = 'loading';
  spinner.appendChild(spinnerIcon);
  spinner.appendChild(document.createTextNode(' Compiling ' + lang + '...'));
  resultEl.appendChild(spinner);
  try {
    const data = await api('POST', '/api/compile', {
      source,
      lang,
    });
    while (resultEl.firstChild) resultEl.removeChild(resultEl.firstChild);
    const ok = document.createElement('div');
    ok.className = 'pg-ok';
    ok.textContent = 'Compiled ' + data.filename;
    resultEl.appendChild(ok);
    pgResultAppendDiagnostics(resultEl, data.diagnostics);
    pgResultAppendLabel(resultEl, 'Script hex (' + (data.scriptHex.length / 2) + ' bytes)');
    pgResultAppendPre(resultEl, data.scriptHex, 'pg-hex');
    pgResultAppendLabel(resultEl, 'Script asm');
    pgResultAppendPre(resultEl, data.scriptAsm, 'pg-asm');
    pgResultAppendAnf(resultEl, data.anfIr);
  } catch (e) {
    while (resultEl.firstChild) resultEl.removeChild(resultEl.firstChild);
    const err = document.createElement('div');
    err.className = 'pg-err';
    err.textContent = 'Compile failed: ' + e.message;
    resultEl.appendChild(err);
    pgResultAppendDiagnostics(resultEl, e.diagnostics);
  }
}

// F-1745: one line per compiler message, with its location when it has one.
// Text only: a message quotes the visitor's source.
function pgResultAppendDiagnostics(parent, diagnostics) {
  for (const d of diagnostics || []) {
    const line = document.createElement('div');
    line.className = d.severity === 'warning' ? 'pg-status' : 'pg-err';
    const where = d.line ? 'line ' + d.line + ':' + (d.column || 0) + ' ' : '';
    line.textContent = d.severity + ': ' + where + d.message;
    parent.appendChild(line);
  }
}

function setStatus(msg) {
  document.getElementById('status').textContent = msg;
}

// F-0242: messages, log entries and bet choices are shown as text, never
// parsed as markup.
function setLoading(msg) {
  const status = document.getElementById('status');
  status.textContent = '';
  const spinner = document.createElement('span');
  spinner.className = 'loading';
  status.appendChild(spinner);
  status.appendChild(document.createTextNode(msg));
}

function satsToDisplay(sats) {
  const btc = (sats / 1e8).toFixed(4);
  return { btc, sats: sats.toLocaleString() };
}

function updateBalances() {
  if (!state) return;
  const a = satsToDisplay(state.aliceBalance);
  document.getElementById('alice-btc').textContent = a.btc;
  document.getElementById('alice-sats').textContent = a.sats;

  const b = satsToDisplay(state.bobBalance);
  document.getElementById('bob-btc').textContent = b.btc;
  document.getElementById('bob-sats').textContent = b.sats;
}

function renderLog() {
  if (!state || !state.log) return;
  const container = document.getElementById('tx-log-entries');
  container.textContent = '';

  for (const entry of state.log) {
    const div = document.createElement('div');
    div.className = 'tx-log-entry';

    const icons = { fund: '\u2713', deploy: '\u25C6', reveal: '\u2605', round: '\u25CB' };
    const icon = icons[entry.type] || '\u00B7';

    const iconEl = document.createElement('span');
    iconEl.className = 'icon ' + entry.type;
    iconEl.textContent = icon;
    div.appendChild(iconEl);

    const msgEl = document.createElement('span');
    msgEl.className = 'msg';
    msgEl.textContent = entry.message;
    div.appendChild(msgEl);

    if (entry.txid) {
      const txEl = document.createElement('span');
      txEl.className = 'txid';
      txEl.textContent = 'txid: ' + entry.txid;
      div.appendChild(txEl);
    }

    container.appendChild(div);
  }

  container.scrollTop = container.scrollHeight;
}

function showBetChoice(player, choice) {
  const el = document.getElementById(player + '-choice');
  el.className = '';
  el.classList.remove('hidden');
  const chip = document.createElement('span');
  chip.className = 'bet-choice ' + choice;
  chip.textContent = choice.toUpperCase();
  el.textContent = '';
  el.appendChild(chip);
}

async function api(method, path, body) {
  const opts = { method };
  if (body) {
    opts.headers = { 'Content-Type': 'application/json' };
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  const data = await resp.json();
  if (!resp.ok) {
    const err = new Error(data.error || 'request failed');
    err.diagnostics = data.diagnostics;
    throw err;
  }
  return data;
}

async function initGame() {
  if (busy) return;
  busy = true;
  const btn = document.getElementById('btn-init');
  btn.disabled = true;
  btn.textContent = 'Initializing...';

  try {
    state = await api('POST', '/api/init', { lang: selectedInitLang() });
    document.getElementById('init-screen').classList.add('hidden');
    document.getElementById('game-screen').classList.remove('hidden');
    updateBalances();
    renderLog();
    busy = false;
    newRound();
  } catch (e) {
    btn.disabled = false;
    btn.textContent = 'Initialize Game';
    busy = false;
    alert('Init failed: ' + e.message);
  }
}

async function newRound() {
  if (busy) return;
  busy = true;

  resetRoundUI();
  setLoading('Starting new round...');

  try {
    state = await api('POST', '/api/round/new');
    document.getElementById('round-number').textContent = state.round;
    document.getElementById('threshold-area').classList.remove('hidden');
    document.getElementById('oracle-area').classList.remove('hidden');
    animateThreshold(state.threshold);
    renderLog();
  } catch (e) {
    setStatus('Error: ' + e.message);
  } finally {
    busy = false;
  }
}

function resetRoundUI() {
  document.getElementById('threshold-area').classList.add('hidden');
  document.getElementById('oracle-area').classList.add('hidden');
  document.getElementById('reveal-area').classList.add('hidden');
  document.getElementById('result-area').classList.add('hidden');
  document.getElementById('alice-buttons').classList.add('hidden');
  document.getElementById('bob-buttons').classList.add('hidden');
  document.getElementById('alice-choice').classList.add('hidden');
  document.getElementById('bob-choice').classList.add('hidden');
  document.getElementById('oracle-box').textContent = '???';
  document.getElementById('oracle-box').className = 'oracle-box';

  document.getElementById('alice-panel').classList.remove('winner', 'loser');
  document.getElementById('bob-panel').classList.remove('winner', 'loser');
  setStatus('');
}

function animateThreshold(target) {
  const el = document.getElementById('threshold-value');
  let count = 0;
  const duration = 1000;
  const interval = 50;
  const steps = duration / interval;

  const timer = setInterval(() => {
    count++;
    if (count >= steps) {
      clearInterval(timer);
      el.textContent = target;
      showBettingUI();
    } else {
      el.textContent = Math.floor(Math.random() * 100) + 1;
    }
  }, interval);
}

function showBettingUI() {
  document.getElementById('alice-buttons').classList.remove('hidden');
  document.getElementById('bob-buttons').classList.add('hidden');
  setStatus('Alice: pick OVER or UNDER');
}

async function placeBet(player, choice) {
  if (busy) return;
  busy = true;

  setLoading(player === 'alice' ? 'Alice bets ' + choice + '...' : 'Bob bets ' + choice + '...');

  try {
    state = await api('POST', '/api/round/bet', { player, choice });
    updateBalances();
    renderLog();

    showBetChoice('alice', state.aliceBet);
    showBetChoice('bob', state.bobBet);

    document.getElementById('alice-buttons').classList.add('hidden');
    document.getElementById('bob-buttons').classList.add('hidden');

    if (state.phase === 'deployed') {
      setStatus('Contract deployed! Ready to reveal.');
      document.getElementById('reveal-area').classList.remove('hidden');
    } else {
      document.getElementById('bob-buttons').classList.remove('hidden');
      setStatus('Bob: pick your bet');
    }
  } catch (e) {
    setStatus('Error: ' + e.message);
  } finally {
    busy = false;
  }
}

async function revealOracle() {
  if (busy) return;
  busy = true;

  document.getElementById('reveal-area').classList.add('hidden');
  setLoading('Revealing oracle number...');

  const oracleBox = document.getElementById('oracle-box');
  oracleBox.classList.add('rolling');

  await new Promise(resolve => {
    let ticks = 0;
    const maxTicks = 30;
    const timer = setInterval(() => {
      ticks++;
      oracleBox.textContent = Math.floor(Math.random() * 100) + 1;
      if (ticks >= maxTicks) {
        clearInterval(timer);
        resolve();
      }
    }, 60);
  });

  try {
    const result = await api('POST', '/api/round/reveal');
    state = result.state;

    oracleBox.classList.remove('rolling');
    oracleBox.textContent = result.oracle;

    const overWins = result.oracle > state.history[state.history.length - 1].threshold;
    oracleBox.classList.add(overWins ? 'winner-over' : 'winner-under');

    updateBalances();
    renderLog();

    const banner = document.getElementById('result-banner');
    const winnerName = result.winner.charAt(0).toUpperCase() + result.winner.slice(1);
    banner.textContent = winnerName + ' wins 20,000 sats!';
    banner.className = 'result-banner win';
    document.getElementById('result-area').classList.remove('hidden');

    if (result.winner === 'alice') {
      document.getElementById('alice-panel').classList.add('winner');
      document.getElementById('bob-panel').classList.add('loser');
    } else {
      document.getElementById('bob-panel').classList.add('winner');
      document.getElementById('alice-panel').classList.add('loser');
    }

    setStatus('Round complete!');
  } catch (e) {
    oracleBox.classList.remove('rolling');
    oracleBox.textContent = 'ERR';
    setStatus('Error: ' + e.message);
    // F-0127: the server keeps a committed settlement and asks for another
    // reveal to finish it, so the button has to come back.
    document.getElementById('reveal-area').classList.remove('hidden');
  } finally {
    busy = false;
  }
}

// F-0283: the server keeps the round in the visitor's session, so a reload
// must pick it up instead of showing "Initialize Game" over a live round
// (whose Initialize press the server refuses mid-round). Read the session on
// load and render the controls for its phase. A visitor with no session, or a
// failed read, keeps the Initialize screen.
function showResumedRound(s) {
  document.getElementById('round-number').textContent = s.round;
  document.getElementById('threshold-area').classList.remove('hidden');
  document.getElementById('oracle-area').classList.remove('hidden');
  document.getElementById('threshold-value').textContent = s.threshold;
  if (s.aliceBet) showBetChoice('alice', s.aliceBet);
  if (s.bobBet) showBetChoice('bob', s.bobBet);
}

function resumeSession(s) {
  state = s;
  document.getElementById('init-screen').classList.add('hidden');
  document.getElementById('game-screen').classList.remove('hidden');
  updateBalances();
  renderLog();
  resetRoundUI();

  switch (s.phase) {
    case 'betting':
      showResumedRound(s);
      if (s.aliceBet && s.bobBet) {
        // Both bets recorded: an earlier deploy failed. The server retries it
        // when the recorded bet is restated.
        document.getElementById('alice-buttons').classList.remove('hidden');
        setStatus('Deploy failed earlier: pick Alice\'s bet again (' + s.aliceBet.toUpperCase() + ') to retry');
      } else {
        document.getElementById('alice-buttons').classList.remove('hidden');
        setStatus('Alice: pick OVER or UNDER');
      }
      break;
    case 'deployed':
      showResumedRound(s);
      setStatus('Contract deployed! Ready to reveal.');
      document.getElementById('reveal-area').classList.remove('hidden');
      break;
    case 'complete': {
      showResumedRound(s);
      const last = s.history && s.history[s.history.length - 1];
      if (last) {
        const oracleBox = document.getElementById('oracle-box');
        oracleBox.textContent = last.oracle;
        oracleBox.classList.add(last.oracle > last.threshold ? 'winner-over' : 'winner-under');
        const winnerName = last.winner.charAt(0).toUpperCase() + last.winner.slice(1);
        const banner = document.getElementById('result-banner');
        banner.textContent = winnerName + ' wins 20,000 sats!';
        banner.className = 'result-banner win';
        const loser = last.winner === 'alice' ? 'bob' : 'alice';
        document.getElementById(last.winner + '-panel').classList.add('winner');
        document.getElementById(loser + '-panel').classList.add('loser');
      }
      document.getElementById('result-area').classList.remove('hidden');
      setStatus('Round complete!');
      break;
    }
    default:
      // "ready": initialized but no round started yet.
      newRound();
  }
}

async function restoreSession() {
  try {
    const s = await api('GET', '/api/state');
    if (s && s.inited) resumeSession(s);
  } catch (e) {
    // No readable session: stay on the Initialize screen.
  }
}

restoreSession();
