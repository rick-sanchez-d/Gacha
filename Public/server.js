const express = require('express'), bcrypt = require('bcryptjs'), nodemailer = require('nodemailer');
const fs = require('fs'), crypto = require('crypto');
const app = express();
app.use(express.json({ limit: '200kb' }));
app.use(express.static('public'));

const FILE = 'users.json';
const users = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE)) : [];
const save = () => { fs.writeFileSync(FILE + '.tmp', JSON.stringify(users, null, 2)); fs.renameSync(FILE + '.tmp', FILE); };
const cards = JSON.parse(fs.readFileSync('cards.json'));
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const sessions = new Map();
const hits = new Map();
const mail = process.env.SMTP_HOST && nodemailer.createTransport({
  host: process.env.SMTP_HOST, port: 465, secure: true,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
});
const text = (v, max) => String(v ?? '').trim().slice(0, max);
const email = v => text(v, 100).toLowerCase();
const fail = (res, msg, code = 400) => res.status(code).json({ error: msg });
const view = u => ({ username: u.username, name: u.name, bio: u.bio, avatar: u.avatar, coins: u.coins,
  favorite: u.favorite, canClaim: u.claimed !== new Date().toDateString(), cards: u.cards });

function start(res, u) {
  const id = crypto.randomBytes(32).toString('hex');
  sessions.set(id, u.username);
  res.cookie('sid', id, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 6048e5 });
  res.json(view(u));
}
const sid = req => (req.headers.cookie || '').match(/sid=([a-f0-9]+)/)?.[1];
function auth(req, res, next) {
  req.user = users.find(u => u.username === sessions.get(sid(req)));
  req.user ? next() : fail(res, 'Please log in.', 401);
}
function limit(req, res, next) {
  const now = Date.now(), list = (hits.get(req.ip) || []).filter(t => now - t < 6e5);
  if (list.length >= 20) return fail(res, 'Too many tries. Wait 10 minutes.', 429);
  hits.set(req.ip, [...list, now]); next();
}

app.post('/api/signup', limit, async (req, res) => {
  const username = text(req.body.username, 20).toLowerCase(), mailTo = email(req.body.email), pw = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,20}$/.test(username)) return fail(res, 'Username: 3–20 letters, numbers or _.');
  if (!/^\S+@\S+\.\S+$/.test(mailTo)) return fail(res, 'Enter a valid email.');
  if (pw.length < 8) return fail(res, 'Password needs at least 8 characters.');
  const hash = await bcrypt.hash(pw, 12);
  if (users.some(u => u.username === username || u.email === mailTo)) return fail(res, 'Username or email already used.');
  const u = { username, email: mailTo, hash, name: username, bio: '', avatar: '', coins: 500, favorite: '', claimed: '', cards: [...cards] };
  users.push(u); save(); start(res, u);
});
app.post('/api/login', limit, async (req, res) => {
  const who = email(req.body.username);
  const u = users.find(x => x.username === who || x.email === who);
  if (!u || !await bcrypt.compare(String(req.body.password || ''), u.hash)) return fail(res, 'Wrong username or password.');
  start(res, u);
});
app.post('/api/logout', (req, res) => { sessions.delete(sid(req)); res.clearCookie('sid').json({}); });
app.post('/api/forgot', limit, (req, res) => {
  const u = users.find(x => x.email === email(req.body.email));
  if (u) {
    const code = String(crypto.randomInt(100000, 1000000));
    u.reset = { hash: sha(code), until: Date.now() + 6e5, tries: 0 }; save();
    if (mail) mail.sendMail({ from: process.env.SMTP_USER, to: u.email, subject: 'Your reset code', text: `Your code is ${code}. It expires in 10 minutes.` }).catch(console.error);
    else console.log(`TEST reset code for ${u.email}: ${code}`);
  }
  res.json({});
});
app.post('/api/reset', limit, async (req, res) => {
  const u = users.find(x => x.email === email(req.body.email)), r = u?.reset, pw = String(req.body.password || '');
  if (pw.length < 8) return fail(res, 'Password needs at least 8 characters.');
  if (!r || Date.now() > r.until || r.tries >= 5) return fail(res, 'Code expired. Request a new one.');
  r.tries++;
  if (sha(text(req.body.code, 6)) !== r.hash) { save(); return fail(res, 'Wrong code.'); }
  delete u.reset;
  u.hash = await bcrypt.hash(pw, 12); save();
  for (const [k, v] of sessions) if (v === u.username) sessions.delete(k);
  start(res, u);
});
app.get('/api/me', auth, (req, res) => res.json(view(req.user)));
app.post('/api/profile', auth, (req, res) => {
  const u = req.user, b = req.body;
  if (b.avatar) {
    if (!/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.avatar)) return fail(res, 'That picture could not be used.');
    u.avatar = b.avatar;
  }
  u.name = text(b.name, 30) || u.username;
  u.bio = text(b.bio, 160);
  u.favorite = u.cards.some(c => c.url === b.favorite) ? b.favorite : '';
  save(); res.json(view(u));
});
app.post('/api/daily', auth, (req, res) => {
  const u = req.user, today = new Date().toDateString();
  if (u.claimed === today) return fail(res, 'Already claimed today.');
  u.claimed = today; u.coins += 100; save(); res.json(view(u));
});
app.listen(process.env.PORT || 3000, () => console.log('Open http://localhost:' + (process.env.PORT || 3000)));
