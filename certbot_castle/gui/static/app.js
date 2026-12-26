(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };

  function h(tag, attrs) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (key) {
      if (key === 'class') el.className = attrs[key];
      else if (key === 'text') el.textContent = attrs[key];
      else if (key.slice(0, 2) === 'on') el.addEventListener(key.slice(2), attrs[key]);
      else if (attrs[key] !== false && attrs[key] != null) el.setAttribute(key, attrs[key]);
    });
    for (var i = 2; i < arguments.length; i++) {
      var child = arguments[i];
      if (child == null) continue;
      el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return el;
  }

  // The sign-in link leaves a key after the #. It is kept in storage that only
  // this address and port can read, unlike the cookie, and goes in every request.
  var KEY = 'acme-email-key';
  var pageKey = '';
  var signIn = /^#key=([A-Za-z0-9_-]+)$/.exec(location.hash);
  if (signIn) {
    pageKey = signIn[1];
    try { localStorage.setItem(KEY, pageKey); } catch (e) { /* this tab still has it */ }
    history.replaceState(null, '', location.pathname);
  }

  function currentKey() {
    // Another tab may have signed in again since.
    try { return localStorage.getItem(KEY) || pageKey; } catch (e) { return pageKey; }
  }

  function request(method, path, body) {
    var options = { method: method, credentials: 'same-origin', headers: { 'X-ACME-Email-Key': currentKey() } };
    if (method === 'POST') {
      options.headers['Content-Type'] = 'application/json';
      options.headers['X-ACME-Email'] = '1';
      options.body = JSON.stringify(body || {});
    }
    return fetch(path, options).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (!response.ok) {
          var error = new Error(data.error || 'The interface server refused the request.');
          error.status = response.status;
          throw error;
        }
        return data;
      });
    }, function () {
      var error = new Error('The interface has stopped. Start it again from the ACME Email shortcut or launcher.');
      error.offline = true;
      throw error;
    });
  }

  function downloadButton(label, path, name) {
    // A plain link cannot send the key, so ask for a link that works once.
    return h('button', { type: 'button', class: 'btn', text: label, onclick: function () {
      request('POST', '/api/download', { path: path }).then(function (data) {
        var link = h('a', { href: data.url, download: name });
        document.body.appendChild(link);
        link.click();
        link.remove();
      }).catch(function (e) { window.alert(e.message); });
    } });
  }

  function showError(el, message) {
    el.textContent = message || '';
    el.hidden = !message;
  }

  // ---- Views -------------------------------------------------------------
  var views = ['certificates', 'request', 'development', 'activity'];
  var stopped = false;

  function route() {
    if (stopped) return;
    var view = location.hash.replace('#', '');
    if (views.indexOf(view) < 0) view = 'certificates';
    views.forEach(function (name) { $('view-' + name).hidden = name !== view; });
    document.querySelectorAll('.nav-link').forEach(function (link) {
      if (link.dataset.view === view) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
    if (view === 'certificates') loadCertificates();
    if (view === 'development') loadDevelopment();
    window.scrollTo(0, 0);
  }

  // ---- Certificates ------------------------------------------------------
  var dateFormat = new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  function day(iso) { return dateFormat.format(new Date(iso)); }

  function stateText(cert) {
    if (cert.status === 'revoked') return 'Revoked';
    if (cert.status === 'unreadable') return 'Cannot be read';
    if (cert.status === 'expired') return 'Expired ' + day(cert.not_after);
    var days = cert.days_left;
    var left = days < 1 ? 'Expires today' : days === 1 ? 'Expires tomorrow' : 'Expires in ' + days + ' days';
    return cert.status === 'expiring' ? left : 'Valid, ' + left.charAt(0).toLowerCase() + left.slice(1);
  }

  function lifeBar(cert) {
    var start = new Date(cert.not_before).getTime();
    var end = new Date(cert.not_after).getTime();
    var span = Math.max(end - start, 1);
    var spent = Math.min(Math.max((Date.now() - start) / span, 0), 1) * 100;
    var windowShare = Math.min(30 * 864e5 / span, 1) * 100;
    var spentEl = h('div', { class: 'life-spent' });
    spentEl.style.width = spent + '%';
    var windowEl = h('div', { class: 'life-window', title: 'Renewal is due in the last 30 days' });
    windowEl.style.width = windowShare + '%';
    var now = h('div', { class: 'life-now', title: 'Today' });
    now.style.left = spent + '%';
    var label = 'Issued ' + day(cert.not_before) + ', expires ' + day(cert.not_after);
    return h('div', { class: 'life' },
      h('div', { class: 'life-track', role: 'img', 'aria-label': label }, windowEl, spentEl, now),
      h('div', { class: 'life-ends' },
        h('span', { text: 'Issued ' + day(cert.not_before) }),
        h('span', { text: 'Expires ' + day(cert.not_after) })));
  }

  function fact(list, term, value, code) {
    if (!value) return;
    list.appendChild(h('dt', { text: term }));
    list.appendChild(h('dd', { text: value, class: code ? 'code' : null }));
  }

  function certCard(cert) {
    var title = h('h2', { class: 'cert-emails', text: cert.emails.join(', ') });
    if (cert.staging) title.appendChild(h('span', { class: 'tag', text: 'Staging' }));
    var card = h('article', { class: 'cert ' + cert.status },
      h('div', { class: 'cert-top' }, title, h('span', { class: 'cert-state', text: stateText(cert) })));

    if (cert.status === 'unreadable') {
      card.appendChild(h('p', { class: 'hint', text: 'The certificate file at ' + cert.cert_path + ' is missing or damaged.' }));
      return card;
    }
    card.appendChild(lifeBar(cert));

    var actions = h('div', { class: 'cert-actions' });
    if (cert.has_pfx) {
      actions.appendChild(downloadButton('Download .pfx',
        '/api/certificates/' + encodeURIComponent(cert.name) + '/pfx', cert.name + '.pfx'));
    }
    actions.appendChild(downloadButton('Download public certificate (.cer)',
      '/api/certificates/' + encodeURIComponent(cert.name) + '/cer', cert.name + '.cer'));
    if (cert.status !== 'revoked') {
      actions.appendChild(h('button', { type: 'button', class: 'btn', text: 'Renew now',
        onclick: function () { startJob({ command: 'renew', cert_name: cert.name, fingerprint: cert.fingerprint, force: true }); } }));
      actions.appendChild(h('button', { type: 'button', class: 'btn danger', text: 'Revoke',
        onclick: function () { openRevoke(cert); } }));
    }
    card.appendChild(actions);

    var facts = h('dl', { class: 'facts' });
    fact(facts, 'Issued by', cert.issuer);
    fact(facts, 'May be used for', cert.key_usage.join(', '));
    fact(facts, 'Renews with', cert.renews_with);
    fact(facts, 'Serial number', cert.serial, true);
    fact(facts, 'SHA-256 fingerprint', cert.fingerprint, true);
    fact(facts, 'Stored as', cert.name, true);
    card.appendChild(h('details', {}, h('summary', { text: 'Details' }), facts));
    return card;
  }

  var listRequest = 0;

  function loadCertificates() {
    // A late answer to an earlier request can be for the previous folder.
    var current = ++listRequest;
    return request('GET', '/api/certificates').then(function (data) {
      if (current !== listRequest) return;
      var list = $('cert-list');
      list.textContent = '';
      if (!data.certificates.length) {
        list.appendChild(h('div', { class: 'empty' },
          h('strong', { text: 'No certificates yet' }),
          'Request one for your email address to sign and encrypt mail. It takes a few minutes and one reply to an email.'));
      }
      data.certificates.forEach(function (cert) { list.appendChild(certCard(cert)); });
      $('renew-due').hidden = !data.certificates.length;
    }).catch(function (e) {
      if (current !== listRequest) return;
      $('cert-list').textContent = '';
      $('cert-list').appendChild(h('p', { class: 'form-error', text: e.message }));
    });
  }

  // ---- Request form ------------------------------------------------------
  var form = $('request-form');

  function syncMethod() {
    var method = form.elements.method.value;
    form.querySelectorAll('.method-fields').forEach(function (block) {
      block.hidden = block.dataset.method !== method;
    });
  }

  function syncPassphrase() {
    var off = form.elements.no_passphrase.checked;
    form.elements.passphrase.disabled = off;
    form.elements.passphrase2.disabled = off;
  }

  function field(name) {
    var el = form.elements[name];
    return el.type === 'checkbox' ? el.checked : el.value;
  }

  form.addEventListener('change', function () { syncMethod(); syncPassphrase(); });

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var error = $('request-error');
    showError(error, '');
    if (!field('no_passphrase') && field('passphrase') !== field('passphrase2')) {
      return showError(error, 'The two passphrases do not match.');
    }
    var payload = { command: 'cert', emails: field('emails').split(/[\s,;]+/).filter(Boolean), usage: [] };
    form.querySelectorAll('input[name="usage"]:checked').forEach(function (box) { payload.usage.push(box.value); });
    ['method', 'host', 'port', 'login', 'password', 'ssl', 'smtp_host', 'smtp_port', 'smtp_method',
      'smtp_login', 'smtp_password', 'tb_profile', 'tb_bin', 'tb_unsafe', 'outlook_account',
      'passphrase', 'no_passphrase', 'contact', 'agree_tos', 'test', 'dry_run', 'no_verify_ssl',
      'key_path'].forEach(function (name) { payload[name] = field(name); });
    startJob(payload, error).then(function (started) {
      if (!started) return;
      ['password', 'smtp_password', 'passphrase', 'passphrase2'].forEach(function (name) {
        form.elements[name].value = '';
      });
    });
  });

  // ---- Revoke dialog -----------------------------------------------------
  var dialog = $('revoke-dialog');
  var revokeForm = $('revoke-form');
  var revoking = null;

  function openRevoke(cert) {
    revoking = cert;
    revokeForm.reset();
    showError($('revoke-error'), '');
    $('revoke-file-fields').hidden = !!cert;
    $('revoke-title').textContent = cert ? 'Revoke ' + cert.emails.join(', ') + '?' : 'Revoke a certificate from a file';
    $('revoke-text').textContent = cert
      ? 'Mail signed with this certificate stops being trusted. This cannot be undone; you can request a new certificate afterwards.'
      : 'Use this for a certificate that is not in the list. Revoking cannot be undone.';
    dialog.showModal();
  }

  $('revoke-file').addEventListener('click', function () { openRevoke(null); });
  $('revoke-keep').addEventListener('click', function () { dialog.close(); });
  revokeForm.addEventListener('submit', function (event) {
    event.preventDefault();
    var payload = { command: 'revoke', reason: revokeForm.elements.reason.value };
    if (revoking) {
      payload.cert_name = revoking.name;
      payload.fingerprint = revoking.fingerprint;
    } else {
      ['cert_path', 'key_path', 'passphrase'].forEach(function (name) {
        payload[name] = revokeForm.elements[name].value;
      });
      payload.test = revokeForm.elements.test.checked;
    }
    startJob(payload, $('revoke-error')).then(function (started) { if (started) dialog.close(); });
  });

  $('renew-due').addEventListener('click', function () { startJob({ command: 'renew' }); });

  // ---- Local development -------------------------------------------------
  var devForm = $('dev-form');
  var LOCAL_NAMES = ['localhost', '127.0.0.1'];

  function devAction(action, payload, errorEl) {
    showError(errorEl, '');
    return request('POST', '/api/dev/' + action, payload).then(function (data) {
      return loadDevelopment().then(function () {
        if (data.problems && data.problems.length) showError($('dev-page-error'), data.problems.join('\n'));
        return data;
      });
    }).catch(function (e) { showError(errorEl, e.message); return null; });
  }

  function setTrust(action, button) {
    button.disabled = true;
    devAction(action, {}, $('dev-page-error')).then(function (data) {
      button.disabled = false;
      if (!data || !data.commands.length) return;
      var panel = $('dev-ca');
      panel.appendChild(h('p', { text: 'This needs administrator rights. Run these commands in a terminal, then check again:' }));
      panel.appendChild(h('pre', { text: data.commands.join('\n') }));
      panel.appendChild(h('button', { type: 'button', class: 'btn', text: 'Check again', onclick: loadDevelopment }));
    });
  }

  function renderCA(ca) {
    var panel = $('dev-ca');
    panel.textContent = '';
    panel.className = 'ca-panel' + (ca.trusted ? ' trusted' : '');
    var actions = h('div', { class: 'head-actions' });
    if (ca.trusted) {
      panel.appendChild(h('p', { class: 'ca-state', text: 'This computer trusts your development CA' }));
      panel.appendChild(h('p', { class: 'hint', text: 'Certificates below work without browser warnings. Restart browsers that were open when you trusted it.' }));
    } else {
      panel.appendChild(h('p', { class: 'ca-state', text: 'This computer does not trust your development CA yet' }));
      panel.appendChild(h('p', { class: 'hint', text: 'Trust it once, and browsers accept every certificate you create here. Your system may ask you to confirm.' }));
    }
    actions.appendChild(h('button', { type: 'button', class: ca.trusted ? 'btn' : 'btn primary',
      text: ca.trusted ? 'Stop trusting' : 'Trust on this computer',
      onclick: function (e) { setTrust(ca.trusted ? 'untrust' : 'trust', e.currentTarget); } }));
    if (ca.exists) actions.appendChild(downloadButton('Download root certificate', '/api/dev/root', 'rootCA.crt'));
    panel.appendChild(actions);
    if (ca.exists) {
      var facts = h('dl', { class: 'facts' });
      fact(facts, 'Stored in', ca.dir, true);
      fact(facts, 'Expires', day(ca.root_not_after));
      fact(facts, 'SHA-256 fingerprint', ca.root_fingerprint, true);
      panel.appendChild(facts);
      panel.appendChild(h('p', { class: 'hint', text: 'Never share rootCA-key.pem from that folder: whoever has it can impersonate any site to this computer. To trust the CA on a phone or in a container, use the root certificate.' }));
    }
  }

  function isIP(name) { return /^[\d.]+$/.test(name) || name.indexOf(':') >= 0; }

  /** The address to open: a real name if there is one, else what a wildcard or IP gives. */
  function devHost(names) {
    var name = names.filter(function (n) { return n.indexOf('*') < 0 && !isIP(n); })[0] ||
      names.filter(function (n) { return n.indexOf('*') === 0; })[0] || names[0];
    return name.replace('*', 'app');
  }

  function example(title, file, text, run) {
    var button = h('button', { type: 'button', class: 'btn', text: 'Copy', onclick: function () { copyText(text, button); } });
    return h('section', { class: 'example' }, h('h3', { text: title }),
      h('p', {}, 'Add this to ', h('code', { text: file }), ':'), h('pre', { text: text }), button, h('p', { text: run }));
  }

  /** How to use the certificate, with its own paths filled in. */
  function devUsage(cert, ca) {
    var name = devHost(cert.names);
    var host = 'https://' + (name.indexOf(':') >= 0 ? '[' + name + ']' : name);
    // Names lead to 127.0.0.1. An app has to listen on any other address itself.
    var address = isIP(name) ? name : '127.0.0.1';
    var ownAddress = address !== '127.0.0.1' && address !== '::1';
    var kestrel = { Kestrel: { Certificates: { Default: { Path: cert.cert_path, KeyPath: cert.key_path } } } };
    var vite = [
      "import { readFileSync } from 'node:fs'",
      "import react from '@vitejs/plugin-react'",
      "import { defineConfig } from 'vite'",
      '',
      'export default defineConfig({',
      '  plugins: [react()],',
      '  server: {',
      "    host: '" + address + "',",
      '    port: 5173,',
      '    https: {',
      '      cert: readFileSync(' + JSON.stringify(cert.cert_path) + '),',
      '      key: readFileSync(' + JSON.stringify(cert.key_path) + '),',
      '    },',
      '  },',
      '})'
    ].join('\n');
    var steps = h('ul', { class: 'steps' });
    if (!ca.trusted) steps.appendChild(h('li', { text: 'First choose Trust on this computer at the top of this page, then restart your browser.' }));
    if (cert.hosts === false) steps.appendChild(h('li', { text: 'Each name must point to this computer in your hosts file.' }));
    steps.appendChild(h('li', { text: 'Your app reads the files directly. You do not need to download or install the certificate.' }));
    steps.appendChild(h('li', { text: 'After you renew the certificate, restart your app. The paths stay the same.' }));
    return h('details', { class: 'usage' }, h('summary', { text: 'How to use it' }), steps,
      example('ASP.NET Core', 'appsettings.Development.json', JSON.stringify(kestrel, null, 2),
        (ownAddress ? 'In Properties/launchSettings.json, change localhost in the https address of applicationUrl to ' + host.slice(8) + '. ' : '') +
        'Run "dotnet run --launch-profile https". Then open ' + host + ':PORT, where PORT is the https port in Properties/launchSettings.json.'),
      example('React with Vite', 'vite.config.js or vite.config.ts', vite,
        'Run "npm run dev". Then open ' + host + ':5173.'));
  }

  function devCard(cert, hosts, ca) {
    var card = h('article', { class: 'cert ' + cert.status },
      h('div', { class: 'cert-top' }, h('h2', { class: 'cert-emails', text: cert.names.join(', ') }),
        h('span', { class: 'cert-state', text: stateText(cert) })));
    var actions = h('div', { class: 'cert-actions' });
    if (cert.status !== 'unreadable') {
      card.appendChild(lifeBar(cert));
      actions.appendChild(downloadButton('Download .pfx',
        '/api/dev/' + encodeURIComponent(cert.id) + '/pfx', cert.id + '.pfx'));
      actions.appendChild(h('button', { type: 'button', class: 'btn', text: 'Renew', onclick: function () {
        if (!cert.pfx_passphrase) return devAction('create', { names: cert.names }, $('dev-page-error'));
        // The passphrase is not stored, so it has to be entered again.
        devForm.elements.names.value = cert.names.join('\n');
        // Other names would make another certificate instead of renewing this one.
        devForm.elements.local.checked = LOCAL_NAMES.every(function (name) { return cert.names.indexOf(name) >= 0; });
        showError($('dev-error'), 'Enter the passphrase for the new .pfx, then create the certificate again.');
        devForm.elements.passphrase.focus();
      } }));
      // Both when only some of the names are there.
      var hostsButton = function (text, add) {
        actions.appendChild(h('button', { type: 'button', class: 'btn', text: text, onclick: function () {
          devAction('hosts', { id: cert.id, add: add }, $('dev-page-error'));
        } }));
      };
      if (hosts.writable && cert.hosts === false) hostsButton('Point to this computer', true);
      if (hosts.writable && cert.hosts_managed) hostsButton('Remove from hosts file', false);
    }
    actions.appendChild(h('button', { type: 'button', class: 'btn danger', text: 'Delete', onclick: function () {
      if (window.confirm('Delete the certificate and private key for ' + cert.names.join(', ') + '?')) {
        devAction('delete', { id: cert.id }, $('dev-page-error'));
      }
    } }));
    card.appendChild(actions);
    if (cert.status !== 'unreadable') card.appendChild(devUsage(cert, ca));
    var facts = h('dl', { class: 'facts' });
    fact(facts, 'Certificate', cert.cert_path, true);
    fact(facts, 'Private key', cert.key_path, true);
    fact(facts, 'PFX', cert.pfx_path, true);
    fact(facts, 'SHA-256 fingerprint', cert.fingerprint, true);
    if (cert.hosts) card.appendChild(h('p', { class: 'hint', text: 'These names point to this computer in your hosts file.' +
        (cert.hosts_managed ? '' : ' ACME Email did not add those lines, so only you can remove them, by editing the file.') }));
    card.appendChild(h('details', {}, h('summary', { text: 'File locations' }), facts));
    return card;
  }

  var devRequest = 0;

  function loadDevelopment() {
    var current = ++devRequest;  // see loadCertificates
    return request('GET', '/api/dev').then(function (data) {
      if (current !== devRequest) return;
      renderCA(data.ca);
      var list = $('dev-list');
      list.textContent = '';
      data.certificates.forEach(function (cert) { list.appendChild(devCard(cert, data.hosts, data.ca)); });
      $('dev-folder-form').hidden = !data.ca.can_move;
      $('dev-folder-current').textContent = data.ca.dir;
      $('dev-hosts').hidden = !data.hosts.writable;
      $('dev-hosts-help').hidden = data.hosts.writable;
      if (data.hosts.error) showError($('dev-page-error'), data.hosts.error);
    }).catch(function (e) { if (current === devRequest) showError($('dev-page-error'), e.message); });
  }

  devForm.addEventListener('submit', function (event) {
    event.preventDefault();
    var names = devForm.elements.names.value.split(/[\s,;]+/).filter(Boolean);
    // After the names that were typed: the first one names the certificate and its folder.
    if (names.length && devForm.elements.local.checked) names = names.concat(LOCAL_NAMES);
    devAction('create', {
      names: names,
      passphrase: devForm.elements.passphrase.value,
      hosts: !$('dev-hosts').hidden && devForm.elements.hosts.checked
    }, $('dev-error')).then(function (cert) { if (cert) devForm.reset(); });
  });

  // ---- Development certificate folder ------------------------------------
  var devFolder = $('dev-folder-form');
  var devFolderStatus = $('dev-folder-done');
  var devFolderBusy = false;

  function devFolderRequest(path, body, progress, done) {
    if (devFolderBusy) return;
    var setBusy = function (busy) {
      devFolderBusy = busy;
      devFolder.elements.path.readOnly = busy;
      devFolder.querySelectorAll('button').forEach(function (button) { button.setAttribute('aria-disabled', String(busy)); });
    };
    setBusy(true);
    showError($('dev-folder-error'), '');
    devFolderStatus.classList.remove('success');
    devFolderStatus.textContent = progress;
    request('POST', path, body).finally(function () { setBusy(false); }).then(done, function (error) {
      devFolderStatus.textContent = '';
      showError($('dev-folder-error'), error.message);
    });
  }

  devFolder.addEventListener('submit', function (event) {
    event.preventDefault();
    var path = devFolder.elements.path.value.trim();
    if (!path) return showError($('dev-folder-error'), 'Enter the full path of the new folder.');
    devFolderRequest('/api/dev/folder', { path: path }, 'Moving the development certificates…', function (data) {
      devFolder.elements.path.value = '';
      devFolderStatus.classList.add('success');
      devFolderStatus.textContent = 'Moved to ' + data.dir + '. Now change the paths in the settings of your apps; How to use it on each certificate shows the new ones.';
      showError($('dev-folder-error'), data.problems.join('\n'));
      loadDevelopment();
    });
  });

  $('dev-folder-browse').addEventListener('click', function () {
    devFolderRequest('/api/folder/browse', { development: true }, browsePrompt, function (data) {
      devFolderStatus.textContent = data.path ? 'Folder selected. Choose "Move to this folder".' : 'No folder selected.';
      if (data.path) devFolder.elements.path.value = data.path;
    });
  });

  // ---- Jobs --------------------------------------------------------------
  var job = null;        // { id, next, status }
  var timer = null;
  var lastOutput = null; // <pre> that consecutive output lines are appended to
  var RESPONSE = /-----BEGIN ACME RESPONSE-----[\s\S]*?-----END ACME RESPONSE-----/;
  var statusText = {
    running: 'Running',
    succeeded: 'Finished',
    failed: 'Failed',
    cancelled: 'Cancelled'
  };

  function startJob(payload, errorEl) {
    return request('POST', '/api/jobs', payload).then(function (summary) {
      watch(summary.id);
      location.hash = '#activity';
      return true;
    }).catch(function (e) {
      if (errorEl) showError(errorEl, e.message);
      else window.alert(e.message);
      return false;
    });
  }

  function watch(id) {
    clearTimeout(timer);
    job = { id: id, next: 0, status: 'running' };
    lastOutput = null;
    $('job-events').textContent = '';
    $('job-empty').hidden = true;
    var after = document.querySelector('.after-job');
    if (after) after.remove();
    poll();
  }

  function poll() {
    var current = job;
    request('GET', '/api/jobs/' + current.id + '?since=' + current.next).then(function (data) {
      if (job !== current) return;
      data.events.forEach(function (event) { renderEvent(event, data); });
      current.next = data.next;
      current.status = data.status;
      renderStatus(data);
      if (data.status === 'running') timer = setTimeout(poll, 700);
      else finished(data);
    }).catch(function (e) {
      if (job !== current) return;
      $('job-status').className = 'job-status failed';
      $('job-status').textContent = e.message;
    });
  }

  function renderStatus(data) {
    $('job-title').textContent = data.title;
    var status = $('job-status');
    status.className = 'job-status ' + data.status;
    var text = statusText[data.status];
    if (data.status === 'running' && data.pending_prompt) text = 'Waiting for your answer below';
    if (data.status === 'failed' && data.error) text = 'Failed: ' + data.error;
    if (data.status === 'succeeded' && data.error) text = 'Finished, but: ' + data.error;
    status.textContent = text;
    $('job-cancel').hidden = data.status !== 'running';
    var dot = $('activity-dot');
    dot.hidden = data.status !== 'running';
    dot.className = 'dot' + (data.pending_prompt ? ' ask' : '');
  }

  function finished(data) {
    var after = h('p', { class: 'after-job' });
    if (data.status === 'succeeded') {
      after.appendChild(h('a', { class: 'btn primary', href: '#certificates', text: 'Show certificates' }));
    } else if (data.command === 'cert') {
      after.appendChild(h('a', { class: 'btn', href: '#request', text: 'Back to the request' }));
    }
    $('job-events').after(after);
  }

  function copyText(text, button) {
    var label = button.textContent;
    button.disabled = true;  // until its label is back
    var done = function (copied) {
      button.textContent = copied ? 'Copied' : 'Not copied. Select the text above and copy it yourself';
      setTimeout(function () { button.textContent = label; button.disabled = false; }, copied ? 2000 : 8000);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); },
        function () { done(fallbackCopy(text)); });
    } else { done(fallbackCopy(text)); }
  }

  function fallbackCopy(text) {
    var area = h('textarea', {});
    area.value = text;
    document.body.appendChild(area);
    area.select();
    var copied = false;
    try { copied = document.execCommand('copy'); } catch (e) { /* reported by the caller */ }
    area.remove();
    return copied;
  }

  function renderEvent(event, data) {
    var list = $('job-events');
    if (event.type === 'output') {
      if (!lastOutput) {
        if (!event.text.trim()) return;
        lastOutput = h('pre', {});
        list.appendChild(h('li', { class: 'event output' }, lastOutput));
      }
      lastOutput.textContent += (lastOutput.textContent ? '\n' : '') + event.text;
      var item = lastOutput.parentNode;
      var match = RESPONSE.exec(lastOutput.textContent);
      if (match && !item.classList.contains('response')) {
        item.classList.add('response');
        lastOutput.textContent = match[0];
        item.appendChild(h('button', { type: 'button', class: 'btn primary', text: 'Copy response',
          onclick: function (e) { copyText(match[0], e.currentTarget); } }));
        lastOutput = null;
      }
      return;
    }
    lastOutput = null;
    if (event.type === 'notify') {
      list.appendChild(h('li', { class: 'event notify', text: event.text.trim() }));
    } else if (event.type === 'log') {
      list.appendChild(h('li', { class: 'event log', text: event.text }));
    } else if (event.type === 'prompt') {
      list.appendChild(promptItem(event, data.status === 'running' && data.pending_prompt === event.id));
    } else if (event.type === 'answered') {
      var prompt = document.querySelector('[data-prompt="' + event.id + '"]');
      if (prompt) closePrompt(prompt);
    }
  }

  function closePrompt(item) {
    item.classList.add('answered');
    item.querySelectorAll('input, button, select').forEach(function (el) { el.disabled = true; });
  }

  function promptItem(event, open) {
    var item = h('li', { class: 'event prompt', 'data-prompt': event.id });
    var text = event.text.trim();
    var isSubject = /^subject:?$/i.test(text);
    item.appendChild(h('p', { class: 'prompt-text',
      text: isSubject ? 'Paste the entire subject of the challenge email, including "ACME:"' : text }));
    var row = h('form', { class: 'prompt-row' });
    var error = h('p', { class: 'form-error', hidden: '' });
    var answer = function (value) {
      request('POST', '/api/jobs/' + job.id + '/answer', { id: event.id, value: value })
        .then(function () { closePrompt(item); showError(error, ''); })
        .catch(function (e) { showError(error, e.message); });
    };

    if (event.kind === 'yesno') {
      row.appendChild(h('button', { type: 'button', class: 'btn primary', text: event.yes_label || 'Yes',
        onclick: function () { answer(true); } }));
      row.appendChild(h('button', { type: 'button', class: 'btn', text: event.no_label || 'No',
        onclick: function () { answer(false); } }));
    } else if (event.kind === 'menu' || event.kind === 'checklist') {
      var many = event.kind === 'checklist';
      var options = h('div', {});
      (event.choices || []).forEach(function (choice, index) {
        options.appendChild(h('label', { class: 'check' },
          h('input', { type: many ? 'checkbox' : 'radio', name: 'choice', value: many ? choice : String(index),
            checked: !many && index === 0 ? '' : null }), choice));
      });
      row.appendChild(options);
      row.appendChild(h('button', { type: 'submit', class: 'btn primary', text: 'Continue' }));
      row.addEventListener('submit', function (e) {
        e.preventDefault();
        var picked = Array.prototype.map.call(row.querySelectorAll('input:checked'), function (el) { return el.value; });
        answer(many ? picked : Number(picked[0] || 0));
      });
    } else {
      var input = h('input', { type: event.kind === 'secret' ? 'password' : 'text', autocomplete: 'off',
        'aria-label': text, placeholder: isSubject ? 'ACME: ...' : null });
      if (event.default) input.value = event.default;
      row.appendChild(input);
      row.appendChild(h('button', { type: 'submit', class: 'btn primary', text: 'Continue' }));
      row.addEventListener('submit', function (e) {
        e.preventDefault();
        if (isSubject && !input.value.trim()) return showError(error, 'Paste the subject of the challenge email first.');
        answer(event.kind === 'secret' ? input.value : input.value.trim());
      });
      if (open) setTimeout(function () { input.focus(); }, 0);
    }
    item.appendChild(row);
    item.appendChild(error);
    if (!open) closePrompt(item);
    return item;
  }

  $('job-cancel').addEventListener('click', function () {
    if (job) request('POST', '/api/jobs/' + job.id + '/cancel').catch(function () {});
  });

  // ---- Stop --------------------------------------------------------------
  function showStopped() {
    stopped = true;
    clearTimeout(timer);
    views.forEach(function (name) { $('view-' + name).hidden = true; });
    document.querySelector('.rail').hidden = true;
    document.querySelector('.shell').classList.add('stopped');
    $('view-stopped').hidden = false;
    $('view-stopped').focus();
  }

  $('stop-app').addEventListener('click', function () {
    showError($('stop-error'), '');
    // The server knows about jobs that another tab started.
    request('POST', '/api/stop', { idle_only: true }).catch(function (error) {
      if (error.status !== 409) throw error;
      if (!window.confirm(error.message + '\n\nStop anyway? This cancels a running request, renewal or revocation.')) return null;
      return request('POST', '/api/stop');
    }).then(function (result) { if (result) showStopped(); }, function (error) {
      showError($('stop-error'), error.offline
        ? 'ACME Email did not answer, so it may already have stopped. If its icon is still in the notification area, use Stop there.'
        : 'ACME Email did not stop: ' + error.message);
    });
  });

  // ---- Certificate folder ------------------------------------------------
  var folderForm = $('folder-form');
  var folderBrowse = $('folder-browse');
  var folderStatus = $('folder-done');
  var browsePrompt = 'Choose a folder in the new window.';
  var folderBusy = false;

  function setFolder(dir) {
    $('config-dir').textContent = dir;
    $('folder-current').textContent = dir;
  }

  function setFolderBusy(busy) {
    folderBusy = busy;
    folderForm.elements.path.readOnly = busy;
    folderForm.elements.copy.disabled = busy;
    // Keep keyboard focus on the button while the native picker is open.
    folderForm.querySelectorAll('button').forEach(function (button) {
      button.setAttribute('aria-disabled', String(busy));
    });
  }

  function folderRequest(path, body, progress, done) {
    if (folderBusy) return;
    setFolderBusy(true);
    showError($('folder-error'), '');
    folderStatus.classList.remove('success');
    folderStatus.textContent = progress;
    request('POST', path, body).finally(function () {
      setFolderBusy(false);
    }).then(done, function (error) {
      showError($('folder-error'), error.message);
      folderStatus.textContent = 'The path in New folder is unchanged.';
    });
  }

  folderForm.addEventListener('submit', function (e) {
    e.preventDefault();
    if (folderBusy) return;
    var path = folderForm.elements.path.value.trim();
    if (!path) {
      folderStatus.textContent = '';
      showError($('folder-error'), 'Enter the full path of the new folder' +
        (folderBrowse.hidden ? '.' : ', or choose Browse.'));
      folderForm.elements.path.focus();
      return;
    }
    var body = { path: path, copy: folderForm.elements.copy.checked };
    folderRequest('/api/folder', body, 'Switching certificate folders…', function (data) {
      setFolder(data.config_dir);
      loadCertificates();
      folderForm.elements.path.value = '';
      folderStatus.classList.add('success');
      folderStatus.textContent = (data.copied ? 'Your certificates were copied. ' : '') +
        'ACME Email now uses ' + data.config_dir + '.';
    });
  });

  folderBrowse.addEventListener('click', function () {
    folderRequest('/api/folder/browse', {}, browsePrompt, function (data) {
      if (!data.path) {
        folderStatus.textContent = 'No folder selected. The path is unchanged.';
        return;
      }
      folderForm.elements.path.value = data.path;
      folderStatus.textContent = 'Folder selected. Choose "Use this folder" to switch.';
      if (document.activeElement === folderBrowse) folderForm.elements.path.focus();
    });
  });

  // ---- Start -------------------------------------------------------------
  request('GET', '/api/state').then(function (state) {
    setFolder(state.config_dir);
    folderBrowse.hidden = !state.can_browse;
    $('dev-folder-browse').hidden = !state.can_browse;
    $('folder-temporary').hidden = state.remembers_folder;
    $('version').textContent = 'Version ' + state.version;
    if (state.windows) {
      browsePrompt += ' If needed, press Alt+Tab to switch to the folder picker.';
    } else {
      var outlook = $('choice-outlook');
      outlook.classList.add('unavailable');
      outlook.querySelector('input').disabled = true;
    }
    if (state.job) watch(state.job.id);
  }).catch(function () {});

  syncMethod();
  syncPassphrase();
  window.addEventListener('hashchange', route);
  route();
}());
