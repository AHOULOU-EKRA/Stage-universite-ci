const crypto = require('crypto');
const path = require('path');
const express = require('express');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD =
  process.env.ADMIN_PASSWORD || process.env['ADMIN-PASSWORD'] || 'StageCI2026!';

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const SUPABASE_BUCKET = process.env.SUPABASE_BUCKET || 'cvs';

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error('Variables SUPABASE_URL et SUPABASE_SERVICE_ROLE_KEY obligatoires.');
  process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const MAX_CV_BYTES = 2 * 1024 * 1024; // 2 Mo maximum pour un CV PDF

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

function formatOffer(row) {
  return {
    id: row.id,
    title: row.title,
    company: row.company,
    location: row.location || '',
    filiere: row.domain || 'Toutes filières',
    domain: row.domain || 'Toutes filières',
    niveau: row.level || 'Licence / Master',
    level: row.level || 'Licence / Master',
    type: row.type || 'Stage académique',
    description: row.description || '',
    convention_accepted: true,
    conventionAccepted: true,
    created_at: row.created_at
  };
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
  const isValid =
    expectedBuf.length === providedBuf.length &&
    crypto.timingSafeEqual(expectedBuf, providedBuf);

  if (!isValid) {
    const nextCount =
      attempt && (!attempt.lockedUntil || now > attempt.lockedUntil) ? attempt.count + 1 : 1;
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
    const { data, error } = await supabase
      .from('offers')
      .select('*')
      .order('created_at', { ascending: false });

    if (error) throw error;
    res.json((data || []).map(formatOffer));
  } catch (err) {
    console.error('Erreur GET /api/offers:', err);
    res.status(500).json({ error: 'Erreur serveur lors de la lecture des offres.' });
  }
});

// 2. Ajouter une offre (Admin)
app.post('/api/offers', requireAdminAuth, async (req, res) => {
  try {
    const title = cleanText(req.body?.title, 150);
    const company = cleanText(req.body?.company, 150);
    const location = cleanText(req.body?.location, 120);
    const domain = cleanText(req.body?.filiere || req.body?.domain, 100) || 'Toutes filières';
    const level = cleanText(req.body?.niveau || req.body?.level, 80) || 'Licence / Master';
    const type = cleanText(req.body?.type, 80) || 'Stage académique';
    const description = cleanText(req.body?.description, 2000);

    if (!title || !company || !location) {
      return res.status(400).json({ error: 'Titre, entreprise et lieu sont obligatoires.' });
    }

    const { data, error } = await supabase
      .from('offers')
      .insert([{ title, company, location, domain, level, type, description }])
      .select('*')
      .single();

    if (error) throw error;
    res.status(201).json(formatOffer(data));
  } catch (err) {
    console.error('Erreur POST /api/offers:', err);
    res.status(500).json({ error: "Erreur lors de l'ajout de l'offre." });
  }
});

// 3. Supprimer une offre (Admin)
app.delete('/api/offers/:id', requireAdminAuth, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 64);
    if (!id) {
      return res.status(400).json({ error: 'Identifiant d’offre invalide.' });
    }

    const { data, error } = await supabase
      .from('offers')
      .delete()
      .eq('id', id)
      .select('id');

    if (error) throw error;
    if (!data || data.length === 0) {
      return res.status(404).json({ error: 'Offre introuvable.' });
    }
    res.json({ message: 'Offre supprimée.' });
  } catch (err) {
    console.error('Erreur DELETE /api/offers:', err);
    res.status(500).json({ error: 'Erreur lors de la suppression.' });
  }
});

// 4. Soumettre une candidature avec CV PDF optionnel sécurisé
app.post('/api/applications', async (req, res) => {
  let uploadedStoragePath = null;
  try {
    const offerId = cleanText(req.body?.offerId, 64) || null;
    const studentName = cleanText(req.body?.studentName, 150);
    const university = cleanText(req.body?.university, 150) || 'Université publique';
    const domain = cleanText(req.body?.filiere || req.body?.domain, 100);
    const level = cleanText(req.body?.niveau || req.body?.level, 60);
    const needConvention = Boolean(req.body?.needConvention);

    if (!offerId || !studentName) {
      return res.status(400).json({ error: "L'offre et le nom de l'étudiant sont obligatoires." });
    }

    const { data: offer, error: offerError } = await supabase
      .from('offers')
      .select('id')
      .eq('id', offerId)
      .maybeSingle();

    if (offerError) throw offerError;
    if (!offer) {
      return res.status(404).json({ error: "L'offre sélectionnée n'existe plus." });
    }

    const { buffer, originalName, error } = parseAndValidatePdfCv(req.body?.cv);
    if (error) {
      return res.status(400).json({ error });
    }

    let cvPath = null;
    if (buffer) {
      const storageName = `${offerId}/${Date.now()}-${crypto.randomBytes(12).toString('hex')}-${originalName}`;
      const { error: uploadError } = await supabase.storage
        .from(SUPABASE_BUCKET)
        .upload(storageName, buffer, {
          contentType: 'application/pdf',
          upsert: false
        });

      if (uploadError) throw uploadError;
      uploadedStoragePath = storageName;
      cvPath = storageName;
    }

    const { data: created, error: insertError } = await supabase
      .from('applications')
      .insert([
        {
          offer_id: offerId,
          student_name: studentName,
          university,
          domain,
          level,
          cv_path: cvPath || ''
        }
      ])
      .select('*')
      .single();

    if (insertError) throw insertError;

    res.status(201).json({
      message: 'Candidature enregistrée.',
      application: {
        ...created,
        filiere: created.domain,
        niveau: created.level,
        needConvention,
        hasCv: Boolean(created.cv_path)
      }
    });
  } catch (err) {
    if (uploadedStoragePath) {
      await supabase.storage.from(SUPABASE_BUCKET).remove([uploadedStoragePath]).catch(() => {});
    }
    console.error('Erreur POST /api/applications:', err);
    res.status(500).json({ error: "Erreur lors de l'enregistrement de la candidature." });
  }
});

// 5. Consulter toutes les candidatures (Admin)
app.get('/api/applications', requireAdminAuth, async (req, res) => {
  try {
    const { data: apps, error } = await supabase
      .from('applications')
      .select('*')
      .order('created_at', { ascending: false });

    if (error) throw error;

    const { data: offers } = await supabase.from('offers').select('id, title, company');
    const offerMap = new Map((offers || []).map((o) => [o.id, o]));

    res.json(
      (apps || []).map((a) => {
        const offer = offerMap.get(a.offer_id);
        return {
          ...a,
          filiere: a.domain,
          niveau: a.level,
          offer_title: offer?.title || 'Offre supprimée',
          offer_company: offer?.company || '',
          cv_original_name: a.cv_path ? path.basename(a.cv_path) : null,
          hasCv: Boolean(a.cv_path)
        };
      })
    );
  } catch (err) {
    console.error('Erreur GET /api/applications:', err);
    res.status(500).json({ error: 'Erreur lors de la lecture des candidatures.' });
  }
});

// 6. Télécharger le CV d'une candidature via lien signé temporaire (Admin uniquement)
app.get('/api/applications/:id/cv', requireAdminAuth, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 64);
    if (!id) {
      return res.status(400).json({ error: 'Identifiant de candidature invalide.' });
    }

    const { data: appRow, error } = await supabase
      .from('applications')
      .select('cv_path')
      .eq('id', id)
      .maybeSingle();

    if (error) throw error;
    if (!appRow || !appRow.cv_path) {
      return res.status(404).json({ error: 'Aucun CV joint à cette candidature.' });
    }

    const { data: signed, error: signError } = await supabase.storage
      .from(SUPABASE_BUCKET)
      .createSignedUrl(appRow.cv_path, 120, {
        download: sanitizeDownloadFilename(path.basename(appRow.cv_path))
      });

    if (signError || !signed?.signedUrl) {
      return res.status(404).json({ error: 'Fichier CV introuvable dans le stockage.' });
    }

    return res.json({ url: signed.signedUrl, expiresInSeconds: 120 });
  } catch (err) {
    console.error('Erreur GET /api/applications/:id/cv:', err);
    res.status(500).json({ error: 'Erreur lors de la génération du lien de téléchargement.' });
  }
});

app.use((err, req, res, next) => {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Requête ou fichier CV trop volumineux (max 2 Mo).' });
  }
  console.error(err);
  res.status(500).json({ error: 'Erreur interne du serveur.' });
});

app.listen(PORT, () => {
  console.log(`Application démarrée sur http://localhost:${PORT}`);
});
