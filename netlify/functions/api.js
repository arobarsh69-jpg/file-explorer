const crypto = require('crypto');
const { getStore } = require('@netlify/blobs');

const ADMIN_USER       = process.env.ADMIN_USER;
const ADMIN_PASS       = process.env.ADMIN_PASS;
const ADMIN_PANEL_PASS = process.env.ADMIN_PANEL_PASS;

const SESSION_TTL = 7 * 24 * 60 * 60 * 1000;
const MAX_BYTES   = 50 * 1024 * 1024; // 50 MB limit

exports.handler = async (event) => {
  // Explicitly connect using the Netlify variables we set
  const S = (name) => getStore({ 
    name: name,
    siteID: process.env.BLOBS_SITE_ID,
    token: process.env.BLOBS_TOKEN
  });
  
  function hashPw(pw, salt) {
    const s = salt || crypto.randomBytes(16).toString('hex');
    const h = crypto.pbkdf2Sync(pw, s, 120000, 32, 'sha256').toString('hex');
    return s + ':' + h;
  }
  function verifyPw(pw, stored) {
    if (!stored || !stored.includes(':')) return false;
    const [salt, h] = stored.split(':');
    const test = crypto.pbkdf2Sync(pw, salt, 120000, 32, 'sha256').toString('hex');
    try { return crypto.timingSafeEqual(Buffer.from(h,'hex'), Buffer.from(test,'hex')); } catch { return false; }
  }
  function cookies(h) {
    const o = {};
    if (!h) return o;
    h.split(';').forEach(p => { const i = p.indexOf('='); if (i<0) return;
      o[p.slice(0,i).trim()] = decodeURIComponent(p.slice(i+1).trim()); });
    return o;
  }
  
  // FIXED: Using multiValueHeaders to ensure Netlify saves the session cookie
  function jres(data, status, extra) {
    const res = { 
      statusCode: status || 200,
      headers: { 'Content-Type':'application/json', 'Cache-Control':'no-store' },
      body: JSON.stringify(data) 
    };
    if (extra) {
      for (const key in extra) {
        if (key.toLowerCase() === 'set-cookie') {
          res.multiValueHeaders = res.multiValueHeaders || {};
          res.multiValueHeaders['Set-Cookie'] = [extra[key]];
        } else {
          res.headers[key] = extra[key];
        }
      }
    }
    return res;
  }

  function cset(token, maxAge, event) {
    const parts = ['session=' + token, 'Path=/', 'HttpOnly', 'SameSite=Lax'];
    if (maxAge !== undefined) parts.push('Max-Age=' + maxAge);
    const host = (event.headers && event.headers.host) || '';
    if (!/^(localhost|127\.0\.0\.1)/.test(host)) parts.push('Secure');
    return parts.join('; ');
  }
  function ip(event) {
    const h = event.headers || {};
    return h['x-nf-client-connection-ip'] || h['client-ip']
        || ((h['x-forwarded-for']||'').split(',')[0].trim()) || 'unknown';
  }

  async function getSession(event) {
    const token = cookies(event.headers.cookie).session;
    if (!token) return null;
    const s = await S('sessions').get(token, { type:'json' });
    if (!s) return null;
    if (s.expiresAt < Date.now()) { try { await S('sessions').delete(token); } catch{} return null; }
    return { ...s, token };
  }
  async function requireAuth(event) {
    const s = await getSession(event);
    if (!s) { const e = new Error('Not authenticated'); e.status = 401; throw e; }
    return s;
  }
  async function requireAdmin(event) {
    const s = await requireAuth(event);
    if (s.role !== 'admin') { const e = new Error('Admin only'); e.status = 403; throw e; }
    if (!s.adminUnlocked) { const e = new Error('Admin panel locked'); e.status = 403; throw e; }
    return s;
  }
  async function updateSession(token, patch) {
    const cur = await S('sessions').get(token, { type:'json' });
    if (cur) await S('sessions').setJSON(token, { ...cur, ...patch });
  }
  async function logLogin(event, username, ok) {
    try { await S('logs').setJSON(crypto.randomUUID(), {
      username: username || '(blank)', ip: ip(event),
      userAgent: ((event.headers['user-agent']||'').slice(0,300)), ok, at: Date.now()
    }); } catch{}
  }
  async function rateLimited(event) {
    const r = await S('ratelimit').get(ip(event), { type:'json' });
    if (!r) return false;
    if (Date.now() - r.start > 15*60*1000) return false;
    return r.count >= 10;
  }
  async function recordFail(event) {
    const k = ip(event), now = Date.now();
    const r = await S('ratelimit').get(k, { type:'json' });
    if (!r || now - r.start > 15*60*1000) await S('ratelimit').setJSON(k, { count:1, start:now });
    else await S('ratelimit').setJSON(k, { count:r.count+1, start:r.start });
  }

  async function handleLogin(event) {
    if (await rateLimited(event)) return jres({ error:'Too many attempts. Wait 15 min.' }, 429);
    let b; try { b = JSON.parse(event.body || '{}'); } catch { return jres({ error:'Bad request' }, 400); }
    const username = String(b.username||'').trim();
    const password = String(b.password||'');
    if (!username || !password) return jres({ error:'Missing credentials' }, 400);

    let role = null;
    if (ADMIN_USER && username === ADMIN_USER && password === ADMIN_PASS) role = 'admin';
    else {
      const rec = await S('users').get(username, { type:'json' });
      if (rec && verifyPw(password, rec.pwHash)) role = rec.role || 'user';
    }
    await logLogin(event, username, !!role);
    if (!role) { await recordFail(event); return jres({ error:'Incorrect username or password' }, 401); }

    const token = crypto.randomBytes(32).toString('hex');
    await S('sessions').setJSON(token, {
      username, role, adminUnlocked: false,
      createdAt: Date.now(), expiresAt: Date.now() + SESSION_TTL
    });
    return jres({ username, role, adminUnlocked:false }, 200,
      { 'Set-Cookie': cset(token, Math.floor(SESSION_TTL/1000), event) });
  }
  async function handleLogout(event) {
    const t = cookies(event.headers.cookie).session;
    if (t) { try { await S('sessions').delete(t); } catch{} }
    return jres({ ok:true }, 200, { 'Set-Cookie': cset('', 0, event) });
  }
  async function handleSession(event) {
    const s = await getSession(event);
    if (!s) return jres({ authenticated:false });
    return jres({ authenticated:true, username:s.username, role:s.role, adminUnlocked:!!s.adminUnlocked });
  }
  async function handleAdminUnlock(event) {
    const s = await requireAuth(event);
    if (s.role !== 'admin') return jres({ error:'Admin only' }, 403);
    let b; try { b = JSON.parse(event.body||'{}'); } catch { return jres({ error:'Bad request' }, 400); }
    if (b.password !== ADMIN_PANEL_PASS) return jres({ error:'Wrong admin password' }, 401);
    await updateSession(s.token, { adminUnlocked:true });
    return jres({ ok:true });
  }

  async function handleListUsers(event) {
    await requireAdmin(event);
    const store = S('users');
    const listed = await store.list();
    const out = [];
    for (const b of listed.blobs) {
      const rec = await store.get(b.key, { type:'json' });
      if (rec) out.push({ username:rec.username, role:rec.role, createdAt:rec.createdAt });
    }
    if (ADMIN_USER && !out.some(u => u.username === ADMIN_USER))
      out.push({ username:ADMIN_USER, role:'admin', createdAt:0 });
    return jres({ users: out });
  }
  async function handleCreateUser(event) {
    await requireAdmin(event);
    let b; try { b = JSON.parse(event.body||'{}'); } catch { return jres({ error:'Bad request' }, 400); }
    const username = String(b.username||'').trim();
    const password = String(b.password||'');
    const isAdmin = !!b.isAdmin;
    if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) return jres({ error:'Username must be 3–24 chars' }, 400);
    if (password.length < 4) return jres({ error:'Password must be ≥ 4 chars' }, 400);
    if (username === ADMIN_USER) return jres({ error:'Username reserved' }, 400);
    if (await S('users').get(username, { type:'json' })) return jres({ error:'Username exists' }, 400);

    await S('users').setJSON(username, {
      username, pwHash: hashPw(password), role: isAdmin ? 'admin' : 'user', createdAt: Date.now()
    });

    const pend = S('pending');
    const plist = await pend.list();
    let delivered = 0;
    for (const pb of plist.blobs) {
      const x = await pend.get(pb.key, { type:'json' });
      if (!x || x.toUser !== username) continue;
      const meta = await S('file-meta').get(x.fileId, { type:'json' });
      if (meta) {
        meta.sharedWith = meta.sharedWith || [];
        if (!meta.sharedWith.includes(username)) meta.sharedWith.push(username);
        await S('file-meta').setJSON(x.fileId, meta);
        delivered++;
      }
      await pend.delete(pb.key);
    }
    return jres({ ok:true, username, delivered });
  }
  async function handleDeleteUser(event, username) {
    const s = await requireAdmin(event);
    if (username === ADMIN_USER) return jres({ error:'Cannot delete root admin' }, 400);
    if (username === s.username) return jres({ error:'Cannot delete yourself' }, 400);
    await S('users').delete(username);

    const pend = S('pending');
    const plist = await pend.list();
    for (const pb of plist.blobs) {
      const x = await pend.get(pb.key, { type:'json' });
      if (x && (x.fromUser === username || x.toUser === username)) await pend.delete(pb.key);
    }
    const fm = S('file-meta');
    const flist = await fm.list();
    for (const fb of flist.blobs) {
      const meta = await fm.get(fb.key, { type:'json' });
      if (meta && (meta.sharedWith||[]).includes(username)) {
        meta.sharedWith = meta.sharedWith.filter(u => u !== username);
        await fm.setJSON(fb.key, meta);
      }
    }
    for (const fb of flist.blobs) {
      const meta = await fm.get(fb.key, { type:'json' });
      if (meta && meta.owner === username) {
        await fm.delete(fb.key);
        try { await S('file-content').delete(fb.key); } catch {}
      }
    }
    return jres({ ok:true });
  }
  async function handleListLogs(event) {
    await requireAdmin(event);
    const store = S('logs');
    const listed = await store.list();
    const out = [];
    for (const b of listed.blobs) {
      const rec = await store.get(b.key, { type:'json' });
      if (rec) out.push({ id:b.key, ...rec });
    }
    out.sort((a,b) => b.at - a.at);
    return jres({ logs: out.slice(0, 200) });
  }
  async function handleClearLogs(event) {
    await requireAdmin(event);
    const store = S('logs');
    const listed = await store.list();
    for (const b of listed.blobs) await store.delete(b.key);
    return jres({ ok:true });
  }

  async function handleListUsernames(event) {
    await requireAuth(event);
    const listed = await S('users').list();
    const names = listed.blobs.map(b => b.key);
    if (ADMIN_USER && !names.includes(ADMIN_USER)) names.push(ADMIN_USER);
    return jres({ usernames: names });
  }
  async function handleUserExists(event) {
    await requireAuth(event);
    let b; try { b = JSON.parse(event.body||'{}'); } catch { return jres({ error:'Bad request' }, 400); }
    const u = String(b.username||'').trim();
    if (!u) return jres({ exists:false });
    if (u === ADMIN_USER) return jres({ exists:true });
    const rec = await S('users').get(u, { type:'json' });
    return jres({ exists: !!rec });
  }

  async function handleListFiles(event) {
    const s = await requireAuth(event);
    const fm = S('file-meta');
    const listed = await fm.list();
    const out = [];
    for (const b of listed.blobs) {
      const rec = await fm.get(b.key, { type:'json' });
      if (!rec) continue;
      const isAdmin = s.role === 'admin';
      const owner = rec.owner === s.username;
      const shared = (rec.sharedWith||[]).includes(s.username);
      const isPub = !!rec.isPublic;
      if (isAdmin || owner || shared || isPub) out.push(rec);
    }
    return jres({ files: out });
  }
  
  async function handleUploadChunk(event) {
    const s = await requireAuth(event);
    let b; try { b = JSON.parse(event.body||'{}'); } catch { return jres({ error:'Bad request' }, 400); }
    const { uploadId, chunkIndex, totalChunks, name, type, isPublic, data } = b;

    if (!data) return jres({ error:'Missing data' }, 400);

    const chunks = S('chunks');
    const chunkBuffer = Buffer.from(data, 'base64');
    await chunks.set(`${uploadId}-${chunkIndex}`, chunkBuffer.buffer);

    if (chunkIndex === totalChunks - 1) {
      const buffers = [];
      let totalSize = 0;
      for (let i = 0; i < totalChunks; i++) {
        const buf = await chunks.get(`${uploadId}-${i}`, { type: 'arrayBuffer' });
        if (!buf) return jres({ error: `Missing chunk ${i}` }, 400);
        const b2 = Buffer.from(buf);
        buffers.push(b2);
        totalSize += b2.length;
      }
      
      if (totalSize > MAX_BYTES) {
          for (let i = 0; i < totalChunks; i++) await chunks.delete(`${uploadId}-${i}`);
          return jres({ error: `File too large (max ${(MAX_BYTES/1024/1024).toFixed(1)} MB)` }, 413);
      }

      const finalContent = Buffer.concat(buffers);
      const id = crypto.randomUUID();

      const meta = {
        id, name, type, kind: 'file', isPublic: !!isPublic,
        size: finalContent.length,
        owner: s.username, createdAt: Date.now(), sharedWith: []
      };

      await S('file-meta').setJSON(id, meta);
      await S('file-content').set(id, finalContent.buffer);

      for (let i = 0; i < totalChunks; i++) await chunks.delete(`${uploadId}-${i}`);
      return jres({ ok:true, file: meta });
    }
    return jres({ ok:true, chunk: chunkIndex });
  }

  async function handleUploadFile(event) {
    const s = await requireAuth(event);
    let b; try { b = JSON.parse(event.body||'{}'); } catch { return jres({ error:'Bad request' }, 400); }
    const name    = String(b.name||'').slice(0, 200);
    const type    = String(b.type||'application/octet-stream');
    const kind    = b.kind === 'doc' ? 'doc' : 'file';
    const isPub   = !!b.isPublic;
    const subject = String(b.docSubject||'').slice(0, 300);
    const body    = String(b.docBody||'').slice(0, 500000);
    const data    = String(b.data||'');

    if (!name) return jres({ error:'Missing name' }, 400);

    const id = crypto.randomUUID();
    let size = 0, content = null;
    if (kind === 'doc') {
      content = Buffer.from(`Subject: ${subject}\n\n${body}`, 'utf8');
      size = content.length;
    } else {
      if (!data) return jres({ error:'Missing data' }, 400);
      try { content = Buffer.from(data, 'base64'); } catch { return jres({ error:'Bad data' }, 400); }
      size = content.length;
    }
    if (size > MAX_BYTES) return jres({ error:`File too large (max ${(MAX_BYTES/1024/1024).toFixed(1)} MB)` }, 413);

    const meta = {
      id, name, type, size, kind, isPublic: isPub,
      docSubject: kind === 'doc' ? subject : undefined,
      docBody:    kind === 'doc' ? body    : undefined,
      owner: s.username, createdAt: Date.now(), sharedWith: []
    };
    await S('file-meta').setJSON(id, meta);
    await S('file-content').set(id, content.buffer);
    return jres({ ok:true, file: meta });
  }
  async function handleDownloadFile(event, id) {
    await requireAuth(event);
    const meta = await S('file-meta').get(id, { type:'json' });
    if (!meta) return jres({ error:'Not found' }, 404);
    let buf;
    try { buf = await S('file-content').get(id, { type:'arrayBuffer' }); } catch {}
    if (!buf) return jres({ error:'Content missing' }, 404);
    const safeName = (meta.name || 'file').replace(/["\r\n]/g, '');
    return {
      statusCode: 200,
      headers: {
        'Content-Type': meta.type || 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${safeName}"`,
        'Cache-Control': 'private, max-age=0'
      },
      body: Buffer.from(buf).toString('base64'),
      isBase64Encoded: true
    };
  }
  async function handleDeleteFile(event, id) {
    const s = await requireAuth(event);
    const meta = await S('file-meta').get(id, { type:'json' });
    if (!meta) return jres({ error:'Not found' }, 404);
    if (meta.owner !== s.username && s.role !== 'admin') return jres({ error:'Not allowed' }, 403);
    await S('file-meta').delete(id);
    try { await S('file-content').delete(id); } catch {}
    const pend = S('pending');
    const plist = await pend.list();
    for (const pb of plist.blobs) {
      const x = await pend.get(pb.key, { type:'json' });
      if (x && x.fileId === id) await pend.delete(pb.key);
    }
    return jres({ ok:true });
  }
  async function handleShareFile(event, id) {
    const s = await requireAuth(event);
    let b; try { b = JSON.parse(event.body||'{}'); } catch { return jres({ error:'Bad request' }, 400); }
    const target = String(b.username||'').trim();
    if (!target) return jres({ error:'Missing username' }, 400);
    if (target === s.username) return jres({ error:"You can't share with yourself" }, 400);
    if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(target)) return jres({ error:'Invalid username' }, 400);

    const meta = await S('file-meta').get(id, { type:'json' });
    if (!meta) return jres({ error:'File not found' }, 404);
    if (meta.owner !== s.username) return jres({ error:'You can only share your own files' }, 403);

    const existing = target === ADMIN_USER ? true : !!(await S('users').get(target, { type:'json' }));
    if (existing) {
      meta.sharedWith = meta.sharedWith || [];
      if (meta.sharedWith.includes(target)) return jres({ error:'Already shared with that user' }, 400);
      meta.sharedWith.push(target);
      await S('file-meta').setJSON(id, meta);
      return jres({ ok:true, delivered:true });
    } else {
      const pend = S('pending');
      const plist = await pend.list();
      for (const pb of plist.blobs) {
        const x = await pend.get(pb.key, { type:'json' });
        if (x && x.fileId === id && x.toUser === target) return jres({ error:'Share already pending for that user' }, 400);
      }
      await pend.setJSON(crypto.randomUUID(), {
        fileId: id, fromUser: s.username, toUser: target, createdAt: Date.now()
      });
      return jres({ ok:true, delivered:false });
    }
  }
  async function handleUnshareFile(event, id) {
    const s = await requireAuth(event);
    const meta = await S('file-meta').get(id, { type:'json' });
    if (!meta) return jres({ error:'File not found' }, 404);
    meta.sharedWith = (meta.sharedWith||[]).filter(u => u !== s.username);
    await S('file-meta').setJSON(id, meta);
    return jres({ ok:true });
  }
  async function handleListPending(event) {
    const s = await requireAuth(event);
    const store = S('pending');
    const listed = await store.list();
    const out = [];
    for (const b of listed.blobs) {
      const rec = await store.get(b.key, { type:'json' });
      if (rec && rec.fromUser === s.username) out.push({ id:b.key, ...rec });
    }
    return jres({ pending: out });
  }
  async function handleCancelPending(event, id) {
    const s = await requireAuth(event);
    const rec = await S('pending').get(id, { type:'json' });
    if (!rec) return jres({ error:'Not found' }, 404);
    if (rec.fromUser !== s.username && s.role !== 'admin') return jres({ error:'Not allowed' }, 403);
    await S('pending').delete(id);
    return jres({ ok:true });
  }

  let path = event.path.replace(/^\/.netlify\/functions\/api/, '').replace(/^\/api/, '') || '/';
  const m = event.httpMethod;
  const parts = path.split('/').filter(Boolean);

  try {
    if (path === '/login'  && m === 'POST') return await handleLogin(event);
    if (path === '/logout' && m === 'POST') return await handleLogout(event);
    if (path === '/session' && m === 'GET') return await handleSession(event);
    if (path === '/admin/unlock' && m === 'POST') return await handleAdminUnlock(event);
    if (path === '/admin/users'  && m === 'GET')  return await handleListUsers(event);
    if (path === '/admin/users'  && m === 'POST') return await handleCreateUser(event);
    if (parts[0]==='admin' && parts[1]==='users' && parts[2] && m==='DELETE')
      return await handleDeleteUser(event, decodeURIComponent(parts[2]));
    if (path === '/admin/logs' && m === 'GET')    return await handleListLogs(event);
    if (path === '/admin/logs' && m === 'DELETE') return await handleClearLogs(event);
    if (path === '/users' && m === 'GET')         return await handleListUsernames(event);
    if (path === '/users/exists' && m === 'POST') return await handleUserExists(event);
    if (path === '/files' && m === 'GET')         return await handleListFiles(event);
    if (path === '/files' && m === 'POST')        return await handleUploadFile(event);
    if (path === '/upload/chunk' && m === 'POST') return await handleUploadChunk(event);
    
    if (parts[0]==='files' && parts[1] && parts[2]==='share' && m==='POST')
      return await handleShareFile(event, decodeURIComponent(parts[1]));
    if (parts[0]==='files' && parts[1] && parts[2]==='unshare' && m==='POST')
      return await handleUnshareFile(event, decodeURIComponent(parts[1]));
    if (parts[0]==='files' && parts[1] && m==='GET')    return await handleDownloadFile(event, decodeURIComponent(parts[1]));
    if (parts[0]==='files' && parts[1] && m==='DELETE') return await handleDeleteFile(event, decodeURIComponent(parts[1]));
    if (path === '/pending' && m === 'GET')       return await handleListPending(event);
    if (parts[0]==='pending' && parts[1] && m==='DELETE')
      return await handleCancelPending(event, decodeURIComponent(parts[1]));
    return jres({ error:'Not found' }, 404);
  } catch (err) {
    console.error('[fx]', err);
    return jres({ error: err.message || 'Server error' }, err.status || 500);
  }
};
