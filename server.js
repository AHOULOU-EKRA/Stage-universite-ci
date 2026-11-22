const crypto = require('crypto');
const express = require('express');
const fs = require('fs');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'StageCI2026!';

const MAX_CV_BYTES = 2 * 1024 * 1024; // 2 Mo maximum pour un CV PDF
const uploadsDir = path.join(__dirname, 'uploads', 'cvs');
fs.mkdirSync(uploadsDir, { recursive: true });

// Sessions admin en mémoire (durée : 12 heures)
const activeAdminTokens = new Map();
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;

// Protection anti-force brute sur /api/admin/login
const loginAttempts = new Map();
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000;

// Limitation simple du nombre de requêtes par IP sur /api
const rateLimitMap = new Map();
const RATE_WINDOW_MS = 60 * 1000;
const MAX_REQUESTS_PER_WINDOW = 120;

app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self' https://cdn.tailwindcss.com; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
  );
  next();
});

function getClientIp(req) {
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

app.use('/api', (req, res, next) => {
  const ip = getClientIp(req);
  const now = Date.now();
  let entry = rateLimitMap.get(ip);

  if (!entry || now > entry.resetAt) {
    entry = { count: 1, resetAt: now + RATE_WINDOW_MS };
    rateLimitMap.set(ip, entry);
    return next();
  }

  entry.count += 1;
  if (entry.count > MAX_REQUESTS_PER_WINDOW) {
    return res.status(429).json({ error: 'Trop de requêtes. Veuillez patienter une minute.' });
  }

  next();
});

// Limite ajustée à 3.5mb pour supporter l'envoi d'un PDF de 2 Mo encodé en Base64
app.use(express.json({ limit: '3.5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Base de données persistante SQLite
const dbPath = path.join(__dirname, 'database.sqlite');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Erreur de connexion à SQLite :', err.message);
    process.exit(1);
  }
  console.log('Base de données SQLite connectée :', dbPath);
});

function runQuery(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve({ id: this.lastID, changes: this.changes });
    });
  });
}

function getAll(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });
}

function getOne(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });
}

function cleanText(value, maxLength = 500) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, maxLength);
}

function sanitizeDownloadFilename(name) {
  const base = path.basename(String(name || 'cv.pdf')).replace(/[^a-zA-Z0-9._-]/g, '_');
  return base.toLowerCase().endsWith('.pdf') ? base : `${base}.pdf`;
}

// Validation stricte d'un fichier CV PDF encodé en Base64
function parseAndValidatePdfCv(cvData) {
  if (!cvData || typeof cvData !== 'object') {
    return { buffer: null, originalName: null, error: null };
  }

  const originalName = cleanText(cvData.fileName, 120);
  const base64Content = typeof cvData.base64 === 'string' ? cvData.base64.trim() : '';

  if (!originalName || !base64Content) {
    return { buffer: null, originalName: null, error: 'Fichier CV incomplet.' };
  }

  if (!originalName.toLowerCase().endsWith('.pdf')) {
    return { buffer: null, originalName: null, error: 'Seuls les fichiers au format .pdf sont acceptés.' };
  }

  const cleanBase64 = base64Content.includes(',')
    ? base64Content.split(',').pop().trim()
    : base64Content;

  if (!/^[A-Za-z0-9+/=]+$/.test(cleanBase64)) {
    return { buffer: null, originalName: null, error: 'Encodage du fichier CV invalide.' };
  }

  const buffer = Buffer.from(cleanBase64, 'base64');

  if (!buffer.length || buffer.length > MAX_CV_BYTES) {
    return { buffer: null, originalName: null, error: 'Le CV PDF doit faire au maximum 2 Mo.' };
  }

  // Vérification de la signature magique PDF (%PDF-)
  const header = buffer.subarray(0, 5).toString('ascii');
  if (header !== '%PDF-') {
    return { buffer: null, originalName: null, error: 'Le fichier n’est pas un document PDF valide.' };
  }

  return {
    buffer,
    originalName: sanitizeDownloadFilename(originalName),
    error: null
  };
}

function requireAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

  if (!token || !activeAdminTokens.has(token)) {
    return res.status(401).json({ error: 'Authentification administrateur requise.' });
  }

  const expiresAt = activeAdminTokens.get(token);
  if (Date.now() > expiresAt) {
    activeAdminTokens.delete(token);
    return res.status(401).json({ error: 'Session administrateur expirée. Veuillez vous reconnecter.' });
  }

  next();
}

async function initDatabase() {
  await runQuery(`
    CREATE TABLE IF NOT EXISTS offers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      company TEXT NOT NULL,
      location TEXT NOT NULL,
      filiere TEXT NOT NULL,
      niveau TEXT NOT NULL,
      type TEXT NOT NULL,
      description TEXT,
      convention_accepted INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    )
  `);

  await runQuery(`
    CREATE TABLE IF NOT EXISTS applications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      offer_id INTEGER NOT NULL,
      student_name TEXT NOT NULL,
      university TEXT,
      filiere TEXT,
      niveau TEXT,
      need_convention INTEGER NOT NULL DEFAULT 1,
      cv_stored_name TEXT,
      cv_original_name TEXT,
      submitted_at TEXT NOT NULL,
      FOREIGN KEY (offer_id) REFERENCES offers(id) ON DELETE CASCADE
    )
  `);

  // Migration douce si la table existait déjà sans les colonnes CV
  const cols = await getAll('PRAGMA table_info(applications)');
  const colNames = new Set(cols.map((c) => c.name));
  if (!colNames.has('cv_stored_name')) {
    await runQuery('ALTER TABLE applications ADD COLUMN cv_stored_name TEXT');
  }
  if (!colNames.has('cv_original_name')) {
    await runQuery('ALTER TABLE applications ADD COLUMN cv_original_name TEXT');
  }

  const existing = await getOne('SELECT COUNT(*) AS count FROM offers');
  if (existing && existing.count === 0) {
    await runQuery(
      `INSERT INTO offers (title, company, location, filiere, niveau, type, description, convention_accepted, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        'Stagiaire Technicien Électronique & Automatisme',
        'Entreprise Industrielle Partenaire',
        'Abidjan',
        'Sciences & Technologies',
        'L2 / L3',
        'Stage académique',
        'Appui à la maintenance, aux essais et à la documentation technique.',
        1,
        new Date().toISOString()
      ]
    );
  }
}

// 0. Authentification Administrateur
app.post('/api/admin/login', (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const attempt = loginAttempts.get(ip);

  if (attempt && attempt.lockedUntil && now < attempt.lockedUntil) {
    const remainingMin = Math.ceil((attempt.lockedUntil - now) / 60000);
    return res.status(429).json({
      error: `Trop de tentatives échouées. Réessayez dans ${remainingMin} minute(s).`
    });
  }

  const { password } = req.body || {};
  if (typeof password !== 'string' || password.length === 0) {
    return res.status(400).json({ error: 'Le mot de passe est obligatoire.' });
  }

  const expectedBuf = Buffer.from(ADMIN_PASSWORD, 'utf8');
  const providedBuf = Buffer.from(password, 'utf8');
  const isValid = expectedBuf.length === providedBuf.length && crypto.timingSafeEqual(expectedBuf, providedBuf);

  if (!isValid) {
    const nextCount = attempt && (!attempt.lockedUntil || now > attempt.lockedUntil) ? attempt.count + 1 : 1;
    const lockedUntil = nextCount >= MAX_FAILED_ATTEMPTS ? now + LOCK_DURATION_MS : 0;
    loginAttempts.set(ip, { count: nextCount, lockedUntil });

    return res.status(401).json({
      error: lockedUntil
        ? 'Mot de passe incorrect. Connexion bloquée pendant 15 minutes.'
        : 'Mot de passe administrateur incorrect.'
    });
  }

  loginAttempts.delete(ip);

  const token = crypto.randomBytes(24).toString('hex');
  const expiresAt = now + TOKEN_TTL_MS;
  activeAdminTokens.set(token, expiresAt);

  return res.json({
    token,
    expiresAt,
    message: 'Connexion administrateur réussie.'
  });
});

app.post('/api/admin/logout', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (token) {
    activeAdminTokens.delete(token);
  }
  return res.json({ message: 'Déconnexion effectuée.' });
});

// 1. Offres (public)
app.get('/api/offers', async (req, res) => {
  try {
    const rows = await getAll('SELECT * FROM offers ORDER BY id DESC');
    res.json(rows.map((r) => ({ ...r, conventionAccepted: Boolean(r.convention_accepted) })));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erreur serveur lors de la lecture des offres.' });
  }
});

// 2. Ajouter une offre (Admin)
app.post('/api/offers', requireAdminAuth, async (req, res) => {
  try {
    const title = cleanText(req.body?.title, 150);
    const company = cleanText(req.body?.company, 150);
    const location = cleanText(req.body?.location, 120);
    const filiere = cleanText(req.body?.filiere, 100) || 'Toutes filières';
    const niveau = cleanText(req.body?.niveau, 80) || 'Licence / Master';
    const type = cleanText(req.body?.type, 80) || 'Stage académique';
    const description = cleanText(req.body?.description, 2000);
    const conventionAccepted = Boolean(req.body?.conventionAccepted);

    if (!title || !company || !location) {
      return res.status(400).json({ error: 'Titre, entreprise et lieu sont obligatoires.' });
    }

    const result = await runQuery(
      `INSERT INTO offers (title, company, location, filiere, niveau, type, description, convention_accepted, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [title, company, location, filiere, niveau, type, description, conventionAccepted ? 1 : 0, new Date().toISOString()]
    );

    const created = await getOne('SELECT * FROM offers WHERE id = ?', [result.id]);
    res.status(201).json({ ...created, conventionAccepted: Boolean(created.convention_accepted) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Erreur lors de l'ajout de l'offre." });
  }
});

// 3. Supprimer une offre (Admin)
app.delete('/api/offers/:id', requireAdminAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Identifiant d’offre invalide.' });
    }
    const result = await runQuery('DELETE FROM offers WHERE id = ?', [id]);
    if (result.changes === 0) {
      return res.status(404).json({ error: 'Offre introuvable.' });
    }
    res.json({ message: 'Offre supprimée.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erreur lors de la suppression.' });
  }
});

// 4. Soumettre une candidature avec CV PDF optionnel sécurisé
app.post('/api/applications', async (req, res) => {
  let storedFilePath = null;
  try {
    const offerId = Number(req.body?.offerId);
    const studentName = cleanText(req.body?.studentName, 150);
    const university = cleanText(req.body?.university, 150) || 'Université publique';
    const filiere = cleanText(req.body?.filiere, 100);
    const niveau = cleanText(req.body?.niveau, 60);
    const needConvention = Boolean(req.body?.needConvention);

    if (!Number.isInteger(offerId) || offerId <= 0 || !studentName) {
      return res.status(400).json({ error: "L'offre et le nom de l'étudiant sont obligatoires." });
    }

    const offer = await getOne('SELECT id FROM offers WHERE id = ?', [offerId]);
    if (!offer) {
      return res.status(404).json({ error: "L'offre sélectionnée n'existe plus." });
    }

    const { buffer, originalName, error } = parseAndValidatePdfCv(req.body?.cv);
    if (error) {
      return res.status(400).json({ error });
    }

    let cvStoredName = null;
    let cvOriginalName = null;

    if (buffer) {
      cvStoredName = `${crypto.randomBytes(16).toString('hex')}.pdf`;
      cvOriginalName = originalName;
      storedFilePath = path.join(uploadsDir, cvStoredName);
      await fs.promises.writeFile(storedFilePath, buffer, { mode: 0o600 });
    }

    const result = await runQuery(
      `INSERT INTO applications (offer_id, student_name, university, filiere, niveau, need_convention, cv_stored_name, cv_original_name, submitted_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [offerId, studentName, university, filiere, niveau, needConvention ? 1 : 0, cvStoredName, cvOriginalName, new Date().toISOString()]
    );

    const created = await getOne('SELECT * FROM applications WHERE id = ?', [result.id]);
    res.status(201).json({
      message: 'Candidature enregistrée.',
      application: {
        ...created,
        needConvention: Boolean(created.need_convention),
        hasCv: Boolean(created.cv_stored_name)
      }
    });
  } catch (err) {
    if (storedFilePath && fs.existsSync(storedFilePath)) {
      fs.unlink(storedFilePath, () => {});
    }
    console.error(err);
    res.status(500).json({ error: "Erreur lors de l'enregistrement de la candidature." });
  }
});

// 5. Consulter toutes les candidatures (Admin)
app.get('/api/applications', requireAdminAuth, async (req, res) => {
  try {
    const rows = await getAll(`
      SELECT a.id, a.offer_id, a.student_name, a.university, a.filiere, a.niveau,
             a.need_convention, a.cv_original_name, a.submitted_at,
             o.title AS offer_title, o.company AS offer_company
      FROM applications a
      LEFT JOIN offers o ON a.offer_id = o.id
      ORDER BY a.id DESC
    `);

    res.json(
      rows.map((r) => ({
        ...r,
        needConvention: Boolean(r.need_convention),
        hasCv: Boolean(r.cv_original_name)
      }))
    );
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erreur lors de la lecture des candidatures.' });
  }
});

// 6. Télécharger le CV d'une candidature (Admin uniquement)
app.get('/api/applications/:id/cv', requireAdminAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Identifiant de candidature invalide.' });
    }

    const appRow = await getOne('SELECT cv_stored_name, cv_original_name FROM applications WHERE id = ?', [id]);
    if (!appRow || !appRow.cv_stored_name) {
      return res.status(404).json({ error: 'Aucun CV joint à cette candidature.' });
    }

    const safeStoredName = path.basename(appRow.cv_stored_name);
    const fullPath = path.resolve(uploadsDir, safeStoredName);
    if (!fullPath.startsWith(path.resolve(uploadsDir) + path.sep) || !fs.existsSync(fullPath)) {
      return res.status(404).json({ error: 'Fichier CV introuvable sur le disque.' });
    }

    const downloadName = sanitizeDownloadFilename(appRow.cv_original_name || `cv_${id}.pdf`);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', `attachment; filename="${downloadName}"`);
    return res.sendFile(fullPath);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erreur lors du téléchargement du CV.' });
  }
});

app.use((err, req, res, next) => {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Requête ou fichier CV trop volumineux (max 2 Mo).' });
  }
  console.error(err);
  res.status(500).json({ error: 'Erreur interne du serveur.' });
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Application démarrée sur http://localhost:${PORT}`);
      console.log(`Mot de passe Admin actuel : ${ADMIN_PASSWORD}`);
    });
  })
  .catch((err) => {
    console.error("Échec de l'initialisation de la base :", err);
    process.exit(1);
  });