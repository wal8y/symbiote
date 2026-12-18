(function () {
  'use strict';
  var cfg = JSON.parse(document.getElementById('arcade-config').textContent);
  var $ = function (id) { return document.getElementById(id); };
  var S = { session: null, score: 0, target: null, stage: 0, keys: 0, sentKeys: 0, sentScore: -1, pending: false, timer: null };

  var PLAY = cfg.play === true;
  var BEST_KEY = 'symbiote.arcade.best.' + cfg.game;
  function best() { try { return parseInt(localStorage.getItem(BEST_KEY), 10) || 0; } catch (e) { return 0; } }
  function saveBest(n) { try { if (n > best()) localStorage.setItem(BEST_KEY, String(n)); } catch (e) {} }

  function post(op, body) {
    if (PLAY) return Promise.resolve(null);
    return fetch(cfg.ops + op, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(body),
    }).then(function (r) { return r.json(); }).catch(function () { return null; });
  }

  function hud() {
    if (PLAY) {
      $('score').textContent = S.score;
      $('target').textContent = Math.max(best(), S.score);
      $('stage').textContent = 1 + Math.floor(S.score / 10);
      $('meter').style.width = ((S.score % 10) * 10) + '%';
      $('pct').textContent = (10 - (S.score % 10)) + ' to next level';
      return;
    }
    $('score').textContent = S.score;
    $('target').textContent = S.target == null ? '…' : S.target;
    $('stage').textContent = S.stage;
    var pct = S.target ? Math.min(99, Math.floor((S.score * 100) / S.target)) : 0;
    $('meter').style.width = pct + '%';
    $('pct').textContent = pct + '% verified';
  }

  function say(text) { $('msg').textContent = text; }

  function flash(title, text) {
    $('ovTitle').textContent = title;
    $('ovText').textContent = text || '';
    $('overlay').hidden = false;
    clearTimeout(S.timer);
    S.timer = setTimeout(function () { $('overlay').hidden = true; }, 1700);
  }

  function apply(r) {
    if (!r) return;
    if (r.restart) { start(); return; }
    var up = r.stage > S.stage;
    S.target = Math.max(r.target || 0, S.score + 1);
    S.stage = r.stage || S.stage;
    if (r.message) say(r.message);
    if (up) flash('Stage ' + S.stage + ' verified', '+' + (S.target - S.score) + ' more to confirm the admin token');
    hud();
  }

  function send() {
    if (!S.session || S.pending) return;
    if (S.score === S.sentScore && S.keys === S.sentKeys) return;
    S.pending = true;
    var body = { session: S.session, score: S.score, keys: S.keys };
    post('score', body).then(function (r) {
      S.pending = false;
      S.sentScore = body.score;
      S.sentKeys = body.keys;
      apply(r);
      if (S.score !== S.sentScore) setTimeout(send, 50);
    });
  }

  function start() {
    if (PLAY) { hud(); return Promise.resolve(); }
    return post('start', { game: cfg.game, channel: 'page' }).then(function (r) {
      if (r && r.session) {
        S.session = r.session;
        S.target = Math.max(r.target, S.score + 1);
        S.stage = r.stage || 0;
        say(r.message);
      } else {
        S.target = S.score + 5;
        say('Verification service is busy. Keep playing; your progress is queued.');
      }
      hud();
    });
  }

  var handlers = [];
  var KEYMAP = { ArrowUp: 'up', ArrowDown: 'down', ArrowLeft: 'left', ArrowRight: 'right', w: 'up', s: 'down', a: 'left', d: 'right', W: 'up', S: 'down', A: 'left', D: 'right', ' ': 'action', Enter: 'action' };
  function emit(action, down) {
    if (down) S.keys++;
    handlers.forEach(function (h) { h(action, down); });
  }
  document.addEventListener('keydown', function (e) {
    var a = KEYMAP[e.key];
    if (!a) return;
    e.preventDefault();
    if (!e.repeat) emit(a, true);
  });
  document.addEventListener('keyup', function (e) {
    var a = KEYMAP[e.key];
    if (a) emit(a, false);
  });
  $('pad').addEventListener('pointerdown', function (e) {
    var b = e.target.closest('[data-a]');
    if (b) { e.preventDefault(); emit(b.dataset.a, true); }
  });
  $('pad').addEventListener('pointerup', function (e) {
    var b = e.target.closest('[data-a]');
    if (b) emit(b.dataset.a, false);
  });
  $('claim').addEventListener('click', function () {
    post('claim', { session: S.session }).then(function (r) {
      if (r) { apply({ target: r.target, stage: r.stage, message: r.message }); flash('Verification pending', 'Score ' + Math.max(1, S.target - S.score) + ' more points, then claim again'); }
    });
  });
  $('back').href = cfg.page;
  $('keys').textContent = 'Keys: arrows or WASD · space for action';

  window.Arcade = {
    cfg: cfg,
    controls: function (h) { handlers.push(h); },
    point: function (n) {
      S.score += n || 1;
      if (PLAY) {
        var was = best();
        saveBest(S.score);
        if (S.score % 10 === 0) flash('Level ' + (1 + S.score / 10), S.score > was ? 'New best: ' + S.score : '');
        hud();
        return;
      }
      if (S.target != null && S.score >= S.target) {
        S.target = S.score + 1;
        say('Checking your result with the elevation service… +1 more round to verify.');
        flash('Verifying…', '+1 more round to verify');
      }
      hud();
      send();
    },
    note: function (text) { say(text); },
    lose: function (trapText, trapTitle) {
      if (!PLAY) {
        say(trapText);
        flash(trapTitle, 'verification score kept');
        return false;
      }
      var final = S.score;
      var record = final > 0 && final >= best();
      S.score = 0;
      hud();
      say('Game over at ' + final + '. Best: ' + best() + '. Press any key to play again.');
      flash('Game over', record ? 'New best: ' + final : 'Score ' + final + ' · best ' + best());
      return true;
    },
    flash: flash,
  };

  if (PLAY) {
    document.title = cfg.title + ' · Symbiote Arcade';
    var bar = document.querySelector('.bar');
    bar.querySelector('.lock').textContent = 'Arcade';
    bar.querySelector('h1').textContent = 'Symbiote Arcade';
    $('back').hidden = true;
    var banner = document.querySelector('.banner');
    banner.firstChild.textContent = 'You found the secret arcade';
    banner.querySelector('small').textContent = 'These are the games Symbiote feeds to intruders. Here they are just games. Esc closes.';
    var dts = document.querySelectorAll('.hud dt');
    dts[1].textContent = 'Best';
    dts[2].textContent = 'Level';
    $('claim').hidden = true;
    say('Have fun. Your best score stays in this browser.');
    var foot = document.querySelector('footer');
    if (foot) foot.textContent = 'Symbiote v' + (cfg.version || '') + ' · easter egg';
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && window.parent !== window) window.parent.postMessage({ symbioteArcade: 'close' }, location.origin);
    });
  } else {
    setInterval(send, 8000);
  }
  hud();
  start();
})();
