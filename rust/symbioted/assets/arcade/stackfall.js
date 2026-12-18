(function () {
  'use strict';
  var A = window.Arcade;
  var c = document.getElementById('board');
  var g = c.getContext('2d');
  var COLS = 10, ROWS = 20, CELL = 24, SIDE = COLS * CELL;
  var SHAPES = [
    { cells: [[0, 0], [1, 0], [2, 0], [3, 0]], color: '#a78bfa' },
    { cells: [[0, 0], [1, 0], [0, 1], [1, 1]], color: '#f0abfc' },
    { cells: [[0, 0], [1, 0], [2, 0], [1, 1]], color: '#c084fc' },
    { cells: [[0, 0], [0, 1], [1, 1], [2, 1]], color: '#818cf8' },
    { cells: [[0, 0], [1, 0], [1, 1], [2, 1]], color: '#e879f9' },
    { cells: [[0, 0], [1, 0], [0, 1]], color: '#67e8f9' },
  ];
  var grid, piece, nextShape, last = 0, running = false, lines = 0;

  function blank() { grid = []; for (var y = 0; y < ROWS; y++) { grid.push(new Array(COLS).fill(null)); } }
  function pick() { return SHAPES[Math.floor(Math.random() * SHAPES.length)]; }
  function make(shape) { return { cells: shape.cells.map(function (p) { return p.slice(); }), color: shape.color, x: 3, y: 0 }; }
  function fits(cells, x, y) {
    return cells.every(function (p) {
      var cx = p[0] + x, cy = p[1] + y;
      return cx >= 0 && cx < COLS && cy < ROWS && (cy < 0 || !grid[cy][cx]);
    });
  }
  function spawn() {
    piece = make(nextShape || pick());
    nextShape = pick();
    if (!fits(piece.cells, piece.x, piece.y)) {
      blank();
      if (A.lose('The stack reached the top. Board cleared; your verification score is kept.', 'Board cleared')) lines = 0;
    }
  }
  function rotate() {
    var t = piece.cells.map(function (p) { return [-p[1], p[0]]; });
    var mx = Math.min.apply(null, t.map(function (p) { return p[0]; }));
    var my = Math.min.apply(null, t.map(function (p) { return p[1]; }));
    t = t.map(function (p) { return [p[0] - mx, p[1] - my]; });
    [0, -1, 1, -2].some(function (k) {
      if (fits(t, piece.x + k, piece.y)) { piece.cells = t; piece.x += k; return true; }
      return false;
    });
  }
  function lock() {
    piece.cells.forEach(function (p) { var y = p[1] + piece.y; if (y >= 0) grid[y][p[0] + piece.x] = piece.color; });
    var kept = grid.filter(function (row) { return row.some(function (v) { return !v; }); });
    var cleared = ROWS - kept.length;
    while (kept.length < ROWS) kept.unshift(new Array(COLS).fill(null));
    grid = kept;
    if (cleared) { lines += cleared; A.point(cleared); }
    spawn();
  }
  function fall() {
    if (fits(piece.cells, piece.x, piece.y + 1)) piece.y++;
    else lock();
  }

  A.controls(function (a, down) {
    if (!down) return;
    running = true;
    if (a === 'left' && fits(piece.cells, piece.x - 1, piece.y)) piece.x--;
    if (a === 'right' && fits(piece.cells, piece.x + 1, piece.y)) piece.x++;
    if (a === 'up') rotate();
    if (a === 'down') fall();
    if (a === 'action') { while (fits(piece.cells, piece.x, piece.y + 1)) piece.y++; lock(); }
  });

  function block(x, y, color, size) {
    g.fillStyle = color;
    g.shadowColor = color;
    g.shadowBlur = 10;
    g.fillRect(x + 1, y + 1, size - 2, size - 2);
    g.shadowBlur = 0;
    g.fillStyle = 'rgba(255,255,255,.18)';
    g.fillRect(x + 1, y + 1, size - 2, 3);
  }

  function draw() {
    g.fillStyle = '#0b0716';
    g.fillRect(0, 0, c.width, c.height);
    g.strokeStyle = '#160f2b';
    for (var x = 0; x <= SIDE; x += CELL) { g.beginPath(); g.moveTo(x + 0.5, 0); g.lineTo(x + 0.5, c.height); g.stroke(); }
    for (var y = 0; y <= c.height; y += CELL) { g.beginPath(); g.moveTo(0, y + 0.5); g.lineTo(SIDE, y + 0.5); g.stroke(); }
    grid.forEach(function (row, ry) { row.forEach(function (v, rx) { if (v) block(rx * CELL, ry * CELL, v, CELL); }); });
    var gy = piece.y;
    while (fits(piece.cells, piece.x, gy + 1)) gy++;
    g.strokeStyle = 'rgba(196,181,253,.35)';
    piece.cells.forEach(function (p) { g.strokeRect((p[0] + piece.x) * CELL + 2.5, (p[1] + gy) * CELL + 2.5, CELL - 5, CELL - 5); });
    piece.cells.forEach(function (p) { if (p[1] + piece.y >= 0) block((p[0] + piece.x) * CELL, (p[1] + piece.y) * CELL, piece.color, CELL); });
    g.fillStyle = '#120b24';
    g.fillRect(SIDE + 1, 0, c.width - SIDE, c.height);
    g.fillStyle = '#c4b5fd';
    g.font = '11px ui-monospace, monospace';
    g.textAlign = 'left';
    g.fillText('NEXT', SIDE + 14, 24);
    nextShape.cells.forEach(function (p) { block(SIDE + 20 + p[0] * 18, 36 + p[1] * 18, nextShape.color, 18); });
    g.fillStyle = '#c4b5fd';
    g.fillText('ROWS', SIDE + 14, 130);
    g.fillStyle = '#f5f3ff';
    g.font = 'bold 18px ui-monospace, monospace';
    g.fillText(String(lines), SIDE + 14, 154);
    g.font = '10px ui-monospace, monospace';
    g.fillStyle = '#8b7fb8';
    ['◀ ▶ move', '▲ rotate', '▼ soft drop', 'space drop'].forEach(function (t, i) { g.fillText(t, SIDE + 14, 200 + i * 16); });
    if (!running) {
      g.fillStyle = 'rgba(11,7,22,.7)';
      g.fillRect(0, c.height / 2 - 34, SIDE, 68);
      g.fillStyle = '#ede9fe';
      g.font = 'bold 15px ui-monospace, monospace';
      g.textAlign = 'center';
      g.fillText('PRESS ANY KEY', SIDE / 2, c.height / 2 - 4);
      g.font = '11px ui-monospace, monospace';
      g.fillStyle = '#c4b5fd';
      g.fillText('clear rows to verify', SIDE / 2, c.height / 2 + 16);
    }
  }

  blank();
  nextShape = pick();
  spawn();
  (function loop(t) {
    if (running && t - last > Math.max(180, 620 - lines * 12)) { last = t; fall(); }
    draw();
    requestAnimationFrame(loop);
  })(0);
})();
