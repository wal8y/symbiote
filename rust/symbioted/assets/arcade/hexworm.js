(function () {
  'use strict';
  var A = window.Arcade;
  var c = document.getElementById('board');
  var g = c.getContext('2d');
  var CELL = 20, COLS = c.width / CELL, ROWS = c.height / CELL;
  var worm, dir, next, food, running = false, glow = 0;
  var MOVES = { up: { x: 0, y: -1 }, down: { x: 0, y: 1 }, left: { x: -1, y: 0 }, right: { x: 1, y: 0 } };

  function place() {
    for (var i = 0; i < 500; i++) {
      var f = { x: Math.floor(Math.random() * COLS), y: Math.floor(Math.random() * ROWS) };
      if (!worm.some(function (s) { return s.x === f.x && s.y === f.y; })) return f;
    }
    return { x: 0, y: 0 };
  }

  function reset() {
    worm = [{ x: 6, y: 12 }, { x: 5, y: 12 }, { x: 4, y: 12 }];
    dir = { x: 1, y: 0 };
    next = dir;
    food = place();
  }

  A.controls(function (a, down) {
    if (!down) return;
    var m = MOVES[a];
    if (!m) { running = true; return; }
    running = true;
    if (!(m.x === -dir.x && m.y === -dir.y)) next = m;
  });

  function tick() {
    if (!running) return;
    dir = next;
    var h = { x: worm[0].x + dir.x, y: worm[0].y + dir.y };
    var bites = worm.some(function (s) { return s.x === h.x && s.y === h.y; });
    if (h.x < 0 || h.y < 0 || h.x >= COLS || h.y >= ROWS || bites) {
      A.lose('The worm crashed. Round restarted; your verification score is kept.', 'Round restarted');
      reset();
      running = false;
      return;
    }
    worm.unshift(h);
    if (h.x === food.x && h.y === food.y) {
      food = place();
      glow = 8;
      A.point(1);
    } else {
      worm.pop();
    }
  }

  function hex(cx, cy, r) {
    g.beginPath();
    for (var i = 0; i < 6; i++) {
      var t = Math.PI / 3 * i + Math.PI / 6;
      g.lineTo(cx + r * Math.cos(t), cy + r * Math.sin(t));
    }
    g.closePath();
  }

  function draw() {
    g.fillStyle = '#0b0716';
    g.fillRect(0, 0, c.width, c.height);
    g.strokeStyle = '#160f2b';
    g.lineWidth = 1;
    for (var x = 0; x <= c.width; x += CELL) { g.beginPath(); g.moveTo(x + 0.5, 0); g.lineTo(x + 0.5, c.height); g.stroke(); }
    for (var y = 0; y <= c.height; y += CELL) { g.beginPath(); g.moveTo(0, y + 0.5); g.lineTo(c.width, y + 0.5); g.stroke(); }
    g.shadowBlur = 16;
    g.shadowColor = '#f0abfc';
    g.fillStyle = '#f0abfc';
    hex(food.x * CELL + CELL / 2, food.y * CELL + CELL / 2, CELL / 2 - 2);
    g.fill();
    worm.forEach(function (s, i) {
      var k = 1 - i / (worm.length + 4);
      g.shadowColor = '#a78bfa';
      g.shadowBlur = i === 0 ? 18 + glow : 8;
      g.fillStyle = i === 0 ? '#ede9fe' : 'rgba(' + Math.round(124 + 40 * k) + ',' + Math.round(58 + 60 * k) + ',237,1)';
      g.fillRect(s.x * CELL + 2, s.y * CELL + 2, CELL - 4, CELL - 4);
    });
    g.shadowBlur = 0;
    if (glow > 0) glow--;
    if (!running) {
      g.fillStyle = 'rgba(11,7,22,.6)';
      g.fillRect(0, c.height / 2 - 34, c.width, 68);
      g.fillStyle = '#ede9fe';
      g.font = 'bold 16px ui-monospace, monospace';
      g.textAlign = 'center';
      g.fillText('PRESS AN ARROW KEY', c.width / 2, c.height / 2 - 4);
      g.font = '11px ui-monospace, monospace';
      g.fillStyle = '#c4b5fd';
      g.fillText('eat the glyphs · reach the target to unlock', c.width / 2, c.height / 2 + 16);
    }
  }

  reset();
  draw();
  setInterval(function () { tick(); draw(); }, 115);
})();
