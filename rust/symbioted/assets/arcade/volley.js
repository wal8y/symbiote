(function () {
  'use strict';
  var A = window.Arcade;
  var c = document.getElementById('board');
  var g = c.getContext('2d');
  var W = c.width, H = c.height, PW = 74, PH = 10, PY = H - 34, R = 7;
  var paddle = W / 2, held = { left: false, right: false }, ball, trail = [], running = false, rally = 0;

  function serve() {
    var dir = Math.random() < 0.5 ? -1 : 1;
    ball = { x: W / 2, y: 90, vx: dir * (2.2 + Math.random()), vy: 3.2 };
    rally = 0;
  }

  A.controls(function (a, down) {
    if (a === 'left' || a === 'right') held[a] = down;
    if (down) running = true;
  });
  c.addEventListener('pointermove', function (e) {
    var r = c.getBoundingClientRect();
    paddle = Math.max(PW / 2, Math.min(W - PW / 2, (e.clientX - r.left) * (W / r.width)));
    running = true;
  });

  function step() {
    if (held.left) paddle -= 7;
    if (held.right) paddle += 7;
    paddle = Math.max(PW / 2, Math.min(W - PW / 2, paddle));
    if (!running) return;
    ball.x += ball.vx;
    ball.y += ball.vy;
    if (ball.x < R) { ball.x = R; ball.vx = Math.abs(ball.vx); }
    if (ball.x > W - R) { ball.x = W - R; ball.vx = -Math.abs(ball.vx); }
    if (ball.y < R + 24) { ball.y = R + 24; ball.vy = Math.abs(ball.vy); }
    if (ball.vy > 0 && ball.y + R >= PY && ball.y + R <= PY + PH + 6 && Math.abs(ball.x - paddle) <= PW / 2 + R) {
      var off = (ball.x - paddle) / (PW / 2);
      var speed = Math.min(9, Math.hypot(ball.vx, ball.vy) * 1.04);
      ball.vx = speed * off * 0.85;
      ball.vy = -Math.sqrt(Math.max(4, speed * speed - ball.vx * ball.vx));
      ball.y = PY - R;
      rally++;
      A.point(1);
    }
    if (ball.y > H + R) {
      A.lose('Missed. Rally restarted; your verification score is kept.', 'Rally restarted');
      serve();
      running = false;
    }
    trail.push({ x: ball.x, y: ball.y });
    if (trail.length > 12) trail.shift();
  }

  function draw() {
    g.fillStyle = '#0b0716';
    g.fillRect(0, 0, W, H);
    g.strokeStyle = '#1d1433';
    g.setLineDash([6, 8]);
    g.beginPath(); g.moveTo(0, H / 2); g.lineTo(W, H / 2); g.stroke();
    g.setLineDash([]);
    g.fillStyle = '#2e1065';
    g.fillRect(0, 0, W, 24);
    g.fillStyle = '#c4b5fd';
    g.font = '11px ui-monospace, monospace';
    g.textAlign = 'left';
    g.fillText('RALLY ' + rally, 10, 16);
    g.textAlign = 'right';
    g.fillText('NEON VOLLEY', W - 10, 16);
    trail.forEach(function (p, i) {
      g.fillStyle = 'rgba(232,121,249,' + (i / trail.length) * 0.35 + ')';
      g.beginPath(); g.arc(p.x, p.y, R * (i / trail.length), 0, Math.PI * 2); g.fill();
    });
    g.shadowBlur = 18;
    g.shadowColor = '#f0abfc';
    g.fillStyle = '#fdf4ff';
    g.beginPath(); g.arc(ball.x, ball.y, R, 0, Math.PI * 2); g.fill();
    g.shadowColor = '#a78bfa';
    var grad = g.createLinearGradient(paddle - PW / 2, 0, paddle + PW / 2, 0);
    grad.addColorStop(0, '#7c3aed');
    grad.addColorStop(1, '#c084fc');
    g.fillStyle = grad;
    g.fillRect(paddle - PW / 2, PY, PW, PH);
    g.shadowBlur = 0;
    if (!running) {
      g.fillStyle = '#ede9fe';
      g.font = 'bold 16px ui-monospace, monospace';
      g.textAlign = 'center';
      g.fillText('MOVE TO SERVE', W / 2, H / 2 - 20);
      g.font = '11px ui-monospace, monospace';
      g.fillStyle = '#c4b5fd';
      g.fillText('arrows or mouse · every return counts', W / 2, H / 2);
    }
  }

  serve();
  (function loop() { step(); draw(); requestAnimationFrame(loop); })();
})();
