(function () {
  var REDEMPTION_DAYS = 30;
  var PURGE_DAYS = 5;
  var DAY = 86400000;

  function parseISO(s) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(typeof s === 'string' ? s.trim() : '');
    if (!m) return null;
    var y = +m[1], mo = +m[2], d = +m[3];
    var t = Date.UTC(y, mo - 1, d);
    var c = new Date(t);
    if (c.getUTCFullYear() !== y || c.getUTCMonth() !== mo - 1 || c.getUTCDate() !== d) return null;
    return t;
  }

  function pad(n) { return (n < 10 ? '0' : '') + n; }

  function fmt(t) {
    var d = new Date(t);
    return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate());
  }

  function computeDropDates(redemptionStartISO, todayISO) {
    var start = parseISO(redemptionStartISO);
    var today = parseISO(todayISO);
    if (start === null || today === null) return null;
    var endRedemption = start + REDEMPTION_DAYS * DAY;
    var drop = endRedemption + PURGE_DAYS * DAY;
    var elapsed = Math.round((today - start) / DAY);
    var stage;
    if (elapsed < 0) stage = 'Not in redemption yet';
    else if (elapsed < REDEMPTION_DAYS) stage = 'Redemption period';
    else if (elapsed < REDEMPTION_DAYS + PURGE_DAYS) stage = 'Pending delete';
    else stage = 'Past the drop date';
    return {
      start: fmt(start),
      endRedemption: fmt(endRedemption),
      drop: fmt(drop),
      daysLeft: Math.max(0, Math.round((drop - today) / DAY)),
      stage: stage,
      offsets: { start: 0, endRedemption: REDEMPTION_DAYS, drop: REDEMPTION_DAYS + PURGE_DAYS }
    };
  }

  function todayISO() {
    return fmt(Date.now());
  }

  function bind() {
    var input = document.getElementById('redemption-start');
    var out = document.getElementById('result');
    var btn = document.getElementById('calculate');
    if (!input || !out || !btn) return;

    function cell(tag, text) {
      var e = document.createElement(tag);
      e.textContent = text;
      return e;
    }

    function render() {
      var r = computeDropDates(input.value, todayISO());
      out.textContent = '';
      if (!r) {
        out.appendChild(cell('p', 'Enter a valid date.')).className = 'tool-error';
        return;
      }
      var stats = document.createElement('div');
      stats.className = 'stats';
      [['Drop date', r.drop], ['Days left', String(r.daysLeft)], ['Stage today', r.stage]].forEach(function (p) {
        var d = document.createElement('div');
        d.className = 'stat';
        d.appendChild(cell('span', p[0]));
        d.appendChild(cell('strong', p[1]));
        stats.appendChild(d);
      });
      out.appendChild(stats);
      var table = document.createElement('table');
      var head = document.createElement('tr');
      ['Step', 'Date', 'Day'].forEach(function (h) { head.appendChild(cell('th', h)); });
      table.appendChild(head);
      [
        ['Redemption period starts', r.start, r.offsets.start],
        ['Redemption ends, pending delete starts', r.endRedemption, r.offsets.endRedemption],
        ['Purged from the registry', r.drop, r.offsets.drop]
      ].forEach(function (row) {
        var tr = document.createElement('tr');
        tr.appendChild(cell('td', row[0]));
        tr.appendChild(cell('td', row[1]));
        tr.appendChild(cell('td', String(row[2])));
        table.appendChild(tr);
      });
      out.appendChild(table);
    }

    var d = new Date(Date.now() - 10 * DAY);
    input.value = fmt(d.getTime());
    btn.addEventListener('click', render);
    input.addEventListener('input', render);
    input.addEventListener('change', render);
    render();
  }

  if (typeof module !== 'undefined' && module.exports) module.exports = { computeDropDates: computeDropDates };
  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
    else bind();
  }
})();
